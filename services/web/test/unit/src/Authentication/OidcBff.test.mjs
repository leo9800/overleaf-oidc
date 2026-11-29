import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest'
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
} from 'node:crypto'
import { promisify } from 'node:util'
import { once } from 'node:events'
import express from 'express'
import session from 'express-session'
import cookieParser from 'cookie-parser'
import csrf from 'csurf'
import passport from 'passport'
import RedisWrapper from '@overleaf/redis-wrapper'
import OidcClient, {
  accessExpiry,
  OidcSessionExpired,
} from '../../../../app/src/Features/Authentication/OidcClient.mjs'
import OidcGrantStore from '../../../../app/src/Features/Authentication/OidcGrantStore.mjs'
import createOidcIntegration, {
  RENEWAL_COOKIE,
} from '../../../../app/src/Features/Authentication/OidcIntegration.mjs'
import CustomSessionStore from '../../../../app/src/infrastructure/CustomSessionStore.mjs'

const nativeFetch = globalThis.fetch
const issuer = 'https://idp.example/realms/overleaf'
const { publicKey, privateKey } = generateKeyPairSync('rsa', {
  modulusLength: 2048,
})
const settings = {
  issuer,
  redirectUri: 'https://overleaf.example/login/oidc/callback',
  clientId: 'overleaf',
  clientSecret: 'test-client-secret',
  clientAuthMethod: 'client_secret_basic',
  scope: 'openid profile email',
  encryptionKey: randomBytes(32).toString('base64'),
  maxSessionAge: 600_000,
  cookieName: 'overleaf.sid',
  sessionSecret: 'test-session-secret-not-for-production',
}

function jwt(claims, key = privateKey) {
  const input = [
    { alg: 'RS256', kid: 'test-key' },
    {
      iss: issuer,
      aud: 'overleaf',
      sub: 'subject-1',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 300,
      ...claims,
    },
  ]
    .map(value => Buffer.from(JSON.stringify(value)).toString('base64url'))
    .join('.')
  return `${input}.${sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`
}

// Real openid-client discovery, PKCE checks and RSA verification against a
// deterministic HTTPS provider transport. No external IdP is needed in CI.
function provider() {
  const state = {
    nonce: undefined,
    claims: {},
    requests: [],
    lifetime: 120,
    refreshError: false,
    refreshClaims: undefined,
    signingKey: privateKey,
  }
  vi.stubGlobal('fetch', async (input, options) => {
    const url = String(input)
    const json = value =>
      new Response(JSON.stringify(value), {
        headers: { 'Content-Type': 'application/json' },
      })
    if (!url.startsWith(issuer)) return nativeFetch(input, options)
    if (url.endsWith('/.well-known/openid-configuration')) {
      return json({
        issuer,
        authorization_endpoint: `${issuer}/auth`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ['code'],
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
        code_challenge_methods_supported: ['S256'],
      })
    }
    if (url.endsWith('/jwks'))
      return json({
        keys: [
          {
            ...publicKey.export({ format: 'jwk' }),
            kid: 'test-key',
            alg: 'RS256',
            use: 'sig',
          },
        ],
      })
    if (url.endsWith('/token')) {
      const params = new URLSearchParams(options.body)
      state.requests.push({ params, headers: new Headers(options.headers) })
      if (params.get('grant_type') === 'refresh_token') {
        if (state.refreshError)
          return new Response(JSON.stringify({ error: 'invalid_grant' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json' },
          })
        return json({
          access_token: 'access-refreshed',
          token_type: 'Bearer',
          expires_in: state.lifetime,
          refresh_token: 'refresh-rotated',
          ...(state.refreshClaims && { id_token: jwt(state.refreshClaims) }),
        })
      }
      return json({
        access_token: 'access-initial',
        token_type: 'Bearer',
        expires_in: state.lifetime,
        refresh_token: 'refresh-initial',
        id_token: jwt(
          { nonce: state.nonce, ...state.claims },
          state.signingKey
        ),
      })
    }
    throw new Error('Unexpected IdP endpoint')
  })
  return state
}

async function exchange(client, idp) {
  const { transaction } = await client.begin()
  idp.nonce = transaction.nonce
  const url = new URL(settings.redirectUri)
  url.search = new URLSearchParams({ code: 'code', state: transaction.state })
  return client.exchange(url, transaction)
}

afterEach(() => vi.unstubAllGlobals())

describe('OIDC confidential client', () => {
  let client, idp
  beforeEach(() => {
    idp = provider()
    client = new OidcClient(settings)
  })

  it('uses authorization code and S256, with no tokens in the redirect', async () => {
    const { url, transaction } = await client.begin()
    expect(url.searchParams.get('response_type')).toBe('code')
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(url.searchParams.get('code_challenge')).not.toBe(
      transaction.verifier
    )
    expect(url.searchParams.get('code_challenge')).toBe(
      createHash('sha256').update(transaction.verifier).digest('base64url')
    )
    expect(url.href).not.toContain(settings.clientSecret)
    expect(url.searchParams.get('nonce')).toBe(transaction.nonce)
  })

  it('authenticates the backend client and sends the verifier to the token endpoint', async () => {
    const tokens = await exchange(client, idp)
    expect(tokens.claims().sub).toBe('subject-1')
    expect(idp.requests[0].params.get('code_verifier')).toBeTruthy()
    const basic = idp.requests[0].headers.get('authorization').slice(6)
    const [id, secret] = Buffer.from(basic, 'base64')
      .toString()
      .split(':')
      .map(decodeURIComponent)
    expect([id, secret]).toEqual([settings.clientId, settings.clientSecret])
  })

  it.each([
    ['issuer', { iss: 'https://attacker.example' }],
    ['audience', { aud: 'another-client' }],
    ['nonce', { nonce: 'attacker-nonce' }],
    ['expiration', { exp: 1 }],
  ])('rejects an ID token with invalid %s', async (_label, claims) => {
    idp.claims = claims
    await expect(exchange(client, idp)).rejects.toThrow()
  })

  it('verifies the ID token signature against the discovered JWKS', async () => {
    idp.signingKey = generateKeyPairSync('rsa', {
      modulusLength: 2048,
    }).privateKey
    await expect(exchange(client, idp)).rejects.toThrow()
  })

  it('rejects incorrect state before exchanging the code', async () => {
    const { transaction } = await client.begin()
    const url = new URL(`${settings.redirectUri}?code=code&state=incorrect`)
    await expect(client.exchange(url, transaction)).rejects.toThrow()
    expect(idp.requests).toHaveLength(0)
  })

  it('rejects expired login transactions', async () => {
    const { transaction } = await client.begin()
    transaction.createdAt -= 300_001
    await expect(
      client.exchange(new URL(settings.redirectUri), transaction)
    ).rejects.toThrow(OidcSessionExpired)
  })

  it('requires an explicit access token lifetime, including for opaque tokens', () => {
    expect(
      accessExpiry(
        { access_token: 'opaque', token_type: 'Bearer', expires_in: 60 },
        1000
      )
    ).toBe(61_000)
    expect(() =>
      accessExpiry({ access_token: 'opaque', token_type: 'Bearer' })
    ).toThrow()
    expect(() =>
      accessExpiry({
        access_token: 'opaque',
        token_type: 'Bearer',
        expires_in: -1,
      })
    ).toThrow()
  })

  it('preserves subject and absolute deadline across refresh rotation', async () => {
    const deadline = Date.now() + 200_000
    const grant = await client.refresh({
      subject: 'subject-1',
      issuer,
      refresh_token: 'refresh-initial',
      deadline,
    })
    expect(grant.refresh_token).toBe('refresh-rotated')
    expect(grant.deadline).toBe(deadline)
    expect(grant.accessExpiresAt).toBeLessThanOrEqual(deadline)
  })

  it('rejects a changed subject on refresh', async () => {
    idp.refreshClaims = { sub: 'different-user' }
    await expect(
      client.refresh({
        subject: 'subject-1',
        issuer,
        refresh_token: 'refresh',
        deadline: Date.now() + 60_000,
      })
    ).rejects.toThrow(OidcSessionExpired)
  })

  it('requires a fresh authorization flow after invalid_grant', async () => {
    idp.refreshError = true
    await expect(
      client.refresh({
        refresh_token: 'revoked',
        deadline: Date.now() + 60_000,
      })
    ).rejects.toThrow(OidcSessionExpired)
  })

  it('rejects a changed nonce in a refreshed ID token', async () => {
    idp.refreshClaims = { nonce: 'different-nonce' }
    await expect(
      client.refresh({
        subject: 'subject-1',
        issuer,
        nonce: 'original-nonce',
        refresh_token: 'refresh',
        deadline: Date.now() + 60_000,
      })
    ).rejects.toThrow(OidcSessionExpired)
  })

  it('requires HTTPS and confidential credentials', () => {
    expect(
      () => new OidcClient({ ...settings, issuer: 'http://idp.example' })
    ).toThrow()
    expect(() => new OidcClient({ ...settings, clientSecret: '' })).toThrow()
  })
})

describe('OIDC encrypted token records', () => {
  const store = new OidcGrantStore({}, settings.encryptionKey)
  it('authenticates ciphertext and binds it to the session ID', () => {
    const value = store.encrypt('session-1', { refresh_token: 'secret-token' })
    expect(value).not.toContain('secret-token')
    expect(store.decrypt('session-1', value)).toEqual({
      refresh_token: 'secret-token',
    })
    expect(() => store.decrypt('session-2', value)).toThrow()
    const tampered = Buffer.from(value, 'base64')
    tampered[tampered.length - 1] ^= 1
    expect(() =>
      store.decrypt('session-1', tampered.toString('base64'))
    ).toThrow()
  })
})

// These exercise actual Redis Lua scripts and actual Express/Passport session
// rotation. Opt in with a dedicated, disposable OIDC_TEST_REDIS_URL (Redis >=6.2).
describe.runIf(Boolean(process.env.OIDC_TEST_REDIS_URL))(
  'OIDC BFF with Redis and Express',
  () => {
    let redis, store, idp, integration, server, base, jar
    const ownedIds = new Set()
    const user = { _id: 'user-1', email: 'user@example.org' }
    const wrap = fn => (req, res, next) =>
      Promise.resolve(fn(req, res, next)).catch(next)
    function sidFromJar() {
      const value = decodeURIComponent(jar.get(settings.cookieName))
      return value.slice(2, value.lastIndexOf('.'))
    }
    async function request(path, options = {}) {
      const response = await nativeFetch(base + path, {
        redirect: 'manual',
        ...options,
        headers: {
          'X-Forwarded-Proto': 'https',
          Cookie: [...jar].map(([key, value]) => `${key}=${value}`).join('; '),
          ...options.headers,
        },
      })
      for (const line of response.headers.getSetCookie()) {
        const [pair] = line.split(';')
        const pos = pair.indexOf('=')
        const key = pair.slice(0, pos)
        const value = pair.slice(pos + 1)
        if (value) jar.set(key, value)
        else jar.delete(key)
      }
      if (jar.has(settings.cookieName)) ownedIds.add(sidFromJar())
      return response
    }
    async function login() {
      const start = await request('/login/oidc')
      expect(start.status).toBe(302)
      const url = new URL(start.headers.get('location'))
      idp.nonce = url.searchParams.get('nonce')
      const sid = sidFromJar()
      const callback = `/login/oidc/callback?${new URLSearchParams({ code: 'code', state: url.searchParams.get('state') })}`
      const response = await request(callback)
      expect(response.status).toBe(302)
      return { response, sid, callback }
    }
    beforeAll(async () => {
      const url = new URL(process.env.OIDC_TEST_REDIS_URL)
      redis = RedisWrapper.createClient({
        host: url.hostname,
        port: Number(url.port || 6379),
        db: Number(url.pathname.slice(1) || 0),
        password: url.password || undefined,
      })
      await redis.ping()
    })
    afterAll(async () => {
      for (const sid of ownedIds)
        await redis.del(
          `sess:${sid}`,
          `oidc:grant:${sid}`,
          `oidc:lock:${sid}`,
          `oidc:tx:${sid}`
        )
      await redis.quit()
    })
    beforeEach(async () => {
      idp = provider()
      jar = new Map()
      store = new OidcGrantStore(redis, settings.encryptionKey)
      const app = express()
      app.set('trust proxy', true)
      const auth = new passport.Passport()
      auth.serializeUser((user, done) => done(null, user))
      auth.deserializeUser((user, done) => done(null, user))
      integration = createOidcIntegration(settings, {
        redis,
        resolveUser: async () => user,
        refreshUser: async () => {},
        finishLogin: async (user, req, res, options) => {
          await new Promise((resolve, reject) =>
            req.login(user, { keepSessionInfo: true }, error =>
              error ? reject(error) : resolve()
            )
          )
          await options.afterSessionSetup()
          res.redirect('/private')
        },
      })
      app.use(express.urlencoded({ extended: false }))
      app.use(cookieParser(settings.sessionSecret))
      app.use(integration.bootstrap)
      app.use(
        session({
          name: settings.cookieName,
          secret: settings.sessionSecret,
          resave: false,
          saveUninitialized: false,
          store: new CustomSessionStore({ client: redis, oidcEnabled: true }),
          cookie: { secure: true, sameSite: 'lax', maxAge: 600_000 },
        })
      )
      app.use(wrap(integration.middleware))
      app.use(auth.initialize(), auth.session())
      app.use(csrf())
      app.get('/login/oidc', wrap(integration.login))
      app.get('/login/oidc/callback', wrap(integration.callback))
      app.get('/login/oidc/session', integration.status)
      app.get('/private', (req, res) =>
        req.isAuthenticated()
          ? res.json({ csrf: req.csrfToken(), user: req.user._id })
          : res.sendStatus(401)
      )
      app.post('/private', (req, res) =>
        res.sendStatus(req.isAuthenticated() ? 200 : 401)
      )
      app.post(
        '/logout',
        wrap(async (req, res) => {
          integration.clearRenewal(res)
          await promisify(req.logout.bind(req))()
          await promisify(req.session.destroy.bind(req.session))()
          res.sendStatus(200)
        })
      )
      server = app.listen(0, '127.0.0.1')
      await once(server, 'listening')
      base = `http://127.0.0.1:${server.address().port}`
    })
    afterEach(async () => {
      await promisify(server.close.bind(server))()
    })

    it('rotates the session ID, sets protected cookies, and keeps tokens out of session JSON', async () => {
      const { response, sid: oldSid } = await login()
      const sid = sidFromJar()
      expect(sid).not.toBe(oldSid)
      expect(await redis.exists(`sess:${oldSid}`)).toBe(0)
      const cookies = response.headers.getSetCookie()
      expect(cookies.find(line => line.startsWith(RENEWAL_COOKIE))).toMatch(
        /HttpOnly; Secure; SameSite=Strict/
      )
      expect(cookies.join(';')).not.toContain('refresh-initial')
      const stored = await redis.get(`sess:${sid}`)
      expect(stored).not.toContain('access-initial')
      expect(stored).not.toContain('refresh-initial')
      const metadata = JSON.parse(stored).oidc
      const primary = cookies.find(line =>
        line.startsWith(settings.cookieName + '=')
      )
      const expires = Date.parse(primary.match(/Expires=([^;]+)/)[1])
      expect(Math.abs(expires - metadata.accessExpiresAt)).toBeLessThan(1001)
      expect(await redis.pttl(`sess:${sid}`)).toBeGreaterThan(500_000)
    })

    it('renews after the main cookie has expired and preserves CSRF protection', async () => {
      await login()
      const csrfToken = (await (await request('/private')).json()).csrf
      const sid = sidFromJar()
      const grant = await store.read(sid)
      grant.accessExpiresAt = Date.now() - 1
      await redis.set(
        `oidc:grant:${sid}`,
        store.encrypt(sid, grant),
        'PX',
        grant.deadline - Date.now(),
        'XX'
      )
      jar.delete(settings.cookieName) // emulate actual browser expiration
      const response = await request('/private', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ _csrf: csrfToken }),
      })
      expect(response.status).toBe(200)
      expect(sidFromJar()).toBe(sid)
      expect((await store.read(sid)).refresh_token).toBe('refresh-rotated')
      expect((await request('/private', { method: 'POST' })).status).toBe(403)
    })

    it('rejects replayed callbacks', async () => {
      const { callback } = await login()
      expect((await request(callback)).status).toBe(401)
      // Invalid GET callbacks must not provide a logout-CSRF primitive.
      expect((await request('/private')).status).toBe(200)
    })

    it('cannot renew by replaying only the expired primary cookie', async () => {
      await login()
      const sid = sidFromJar()
      const grant = await store.read(sid)
      grant.accessExpiresAt = Date.now() - 1
      await redis.set(
        `oidc:grant:${sid}`,
        store.encrypt(sid, grant),
        'PX',
        grant.deadline - Date.now(),
        'XX'
      )
      jar.delete(RENEWAL_COOKIE)
      expect((await request('/private')).status).toBe(401)
      expect(idp.requests).toHaveLength(1)
      expect(await redis.exists(`sess:${sid}`, `oidc:grant:${sid}`)).toBe(2)
    })

    it('logs out without allowing renewal using stale cookies', async () => {
      await login()
      const sid = sidFromJar()
      const csrfToken = (await (await request('/private')).json()).csrf
      const oldJar = new Map(jar)
      expect(
        (
          await request('/logout', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ _csrf: csrfToken }),
          })
        ).status
      ).toBe(200)
      expect(await redis.exists(`sess:${sid}`, `oidc:grant:${sid}`)).toBe(0)
      jar = oldJar
      jar.delete(settings.cookieName)
      expect((await request('/private')).status).toBe(401)
    })

    it('performs only one rotating refresh across independent workers', async () => {
      const sid = randomUUID()
      ownedIds.add(sid)
      await redis.set(`sess:${sid}`, '{}', 'PX', 60_000)
      await store.create(sid, {
        refresh_token: 'single-use',
        accessExpiresAt: Date.now() - 1,
        deadline: Date.now() + 60_000,
      })
      let count = 0
      const refresh = async grant => {
        count++
        await new Promise(resolve => setTimeout(resolve, 70))
        return {
          ...grant,
          refresh_token: 'rotated',
          accessExpiresAt: Date.now() + 50_000,
        }
      }
      const otherWorker = new OidcGrantStore(redis, settings.encryptionKey)
      const grants = await Promise.all([
        store.current(sid, refresh),
        otherWorker.current(sid, refresh),
        store.current(sid, refresh),
      ])
      expect(count).toBe(1)
      expect(grants.map(grant => grant.refresh_token)).toEqual([
        'rotated',
        'rotated',
        'rotated',
      ])
    })

    it('cannot commit a refresh after logout deletes the session', async () => {
      const sid = randomUUID()
      ownedIds.add(sid)
      await redis.set(`sess:${sid}`, '{}', 'PX', 60_000)
      await store.create(sid, {
        refresh_token: 'single-use',
        accessExpiresAt: Date.now() - 1,
        deadline: Date.now() + 60_000,
      })
      await expect(
        store.current(sid, async grant => {
          await redis.del(`sess:${sid}`, `oidc:grant:${sid}`)
          return { ...grant, accessExpiresAt: Date.now() + 50_000 }
        })
      ).rejects.toThrow(OidcSessionExpired)
      expect(await redis.exists(`sess:${sid}`, `oidc:grant:${sid}`)).toBe(0)
    })
  }
)
