import { createHmac } from 'node:crypto'
import { promisify } from 'node:util'
import cookie from 'cookie'
import OidcClient, {
  accessExpiry,
  OidcSessionExpired,
  OidcRenewalRequired,
} from './OidcClient.mjs'
import OidcGrantStore from './OidcGrantStore.mjs'

export const RENEWAL_COOKIE = '__Host-overleaf.oidc-renewal'
const cookieOptions = {
  path: '/',
  secure: true,
  httpOnly: true,
  sameSite: 'strict',
}

export const clearRenewalCookie = res =>
  res.clearCookie(RENEWAL_COOKIE, cookieOptions)

// Dependency injection keeps the protocol/session integration testable without
// booting the editor, MongoDB, or the other Overleaf services.
export default function createOidcIntegration(settings, deps) {
  const client = new OidcClient(settings)
  const store = new OidcGrantStore(deps.redis, settings.encryptionKey)
  const save = req => promisify(req.session.save.bind(req.session))()
  const clearRenewal = clearRenewalCookie

  function capCookie(req) {
    // express-session calls touch() again at response time. A normal maxAge
    // would slide past the access token's absolute expiration on each request.
    req.session.touch = function () {
      this.cookie.maxAge = Math.max(1, this.oidc.accessExpiresAt - Date.now())
      return this
    }
    req.session.touch()
  }

  return {
    client,
    store,
    bootstrap(req, res, next) {
      res.locals.oidcEnabled = true
      // The renewal cookie is a purpose-prefixed signed identifier, never an
      // OAuth token. Restore it before express-session so CSRF secrets and the
      // normal user-session revocation mechanisms keep working across expiry.
      const renewal = req.signedCookies[RENEWAL_COOKIE]
      if (
        !req.signedCookies[settings.cookieName] &&
        typeof renewal === 'string' &&
        renewal.startsWith('renew:')
      ) {
        const sid = renewal.slice(6)
        const mac = createHmac('sha256', settings.sessionSecret)
          .update(sid)
          .digest('base64')
          .replace(/=+$/, '')
        const cookies = cookie.parse(req.headers.cookie || '')
        cookies[settings.cookieName] = `s:${sid}.${mac}`
        req.headers.cookie = Object.entries(cookies)
          .map(([key, value]) => cookie.serialize(key, value))
          .join('; ')
        req.signedCookies[settings.cookieName] = sid
        req.oidcRestored = true
      }
      next()
    },

    async middleware(req, res, next) {
      if (!req.session?.oidc) {
        if (req.oidcRestored) clearRenewal(res)
        return next()
      }
      try {
        const grant = await store.current(
          req.sessionID,
          async grant => {
            // Recheck deletion/suspension and the issuer+subject binding before
            // extending access. Do not infer identity from a mutable email.
            await deps.refreshUser(req.session, grant)
            return client.refresh(grant)
          },
          {
            allowRefresh:
              req.signedCookies[RENEWAL_COOKIE] === `renew:${req.sessionID}`,
          }
        )
        req.session.oidc = {
          accessExpiresAt: grant.accessExpiresAt,
          deadline: grant.deadline,
        }
        if (req.oidcRestored) req.session.oidc.restoredAt = Date.now()
        capCookie(req)
        res.locals.oidcSession = true
        next()
      } catch (error) {
        if (error instanceof OidcRenewalRequired) {
          // An expired primary cookie alone is insufficient to renew. Do not
          // revoke the legitimate session on a request missing Strict cookies.
          req.session.touch = function () {
            this.cookie.maxAge = 1
            return this
          }
          req.session.touch()
          return res.sendStatus(401)
        }
        if (!(error instanceof OidcSessionExpired)) {
          // No raw provider error/HTTP response in logs or rendered pages.
          return res.status(503).send('SSO temporarily unavailable')
        }
        await promisify(req.session.destroy.bind(req.session))()
        clearRenewal(res)
        res.clearCookie(settings.cookieName, {
          path: '/',
          secure: true,
          httpOnly: true,
          sameSite: 'lax',
        })
        if (req.method === 'GET' && req.path !== '/login/oidc/session') {
          return res.redirect('/login')
        }
        res.sendStatus(401)
      }
    },

    async login(req, res) {
      if (req.session.noSessionCallback) return res.sendStatus(400)
      try {
        const { transaction, url } = await client.begin()
        await deps.redis.set(
          `oidc:tx:${req.sessionID}`,
          store.encrypt(req.sessionID, transaction),
          'EX',
          300
        )
        req.session.oidcLogin = true // ensure the correlation cookie is sent
        await save(req)
        res.set({
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
        })
        res.redirect(url.href)
      } catch (error) {
        res.status(503).send('SSO temporarily unavailable')
      }
    },

    async callback(req, res) {
      res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' })
      let completingLogin = false
      try {
        // GETDEL makes callbacks single-use even across workers. The fixed
        // redirect URI avoids trusting Host/X-Forwarded-Host from the request.
        const value = await deps.redis.getdel(`oidc:tx:${req.sessionID}`)
        delete req.session.oidcLogin
        if (!value) throw new OidcSessionExpired('Missing login transaction')
        const transaction = store.decrypt(req.sessionID, value)
        const url = new URL(settings.redirectUri)
        url.search = new URL(req.originalUrl, settings.redirectUri).search
        const requestedAt = Date.now()
        const tokens = await client.exchange(url, transaction)
        const accessExpiresAt = accessExpiry(tokens, requestedAt)
        const claims = tokens.claims()
        const user = await deps.resolveUser(claims)
        const now = Date.now()
        let deadline = requestedAt + settings.maxSessionAge
        if (Number.isFinite(tokens.refresh_expires_in)) {
          deadline = Math.min(
            deadline,
            requestedAt + tokens.refresh_expires_in * 1000
          )
        }
        if (!tokens.refresh_token)
          deadline = Math.min(deadline, accessExpiresAt)
        const grant = {
          issuer: claims.iss,
          subject: claims.sub,
          nonce: claims.nonce,
          authTime: claims.auth_time,
          access_token: tokens.access_token,
          id_token: tokens.id_token,
          refresh_token: tokens.refresh_token,
          accessExpiresAt: Math.min(deadline, accessExpiresAt),
          deadline,
        }
        if (grant.accessExpiresAt <= now)
          throw new OidcSessionExpired('Expired grant')
        completingLogin = true
        await deps.finishLogin(user, req, res, {
          afterSessionSetup: async () => {
            // Passport has regenerated the session ID by this point.
            req.session.oidc = {
              accessExpiresAt: grant.accessExpiresAt,
              deadline,
            }
            capCookie(req)
            await save(req)
            await store.create(req.sessionID, grant)
            if (grant.refresh_token) {
              res.cookie(RENEWAL_COOKIE, `renew:${req.sessionID}`, {
                ...cookieOptions,
                signed: true,
                maxAge: deadline - Date.now(),
              })
            }
          },
        })
      } catch (error) {
        // A partial login must not survive a failed token/session-store write.
        if (completingLogin) {
          await promisify(req.session.destroy.bind(req.session))()
          clearRenewal(res)
        }
        res.status(401).send('SSO login failed. Please start a new login.')
      }
    },

    status(req, res) {
      res.set('Cache-Control', 'no-store')
      if (!req.session.oidc) return res.sendStatus(401)
      res.json({ expiresAt: req.session.oidc.accessExpiresAt })
    },

    clearRenewal,
  }
}
