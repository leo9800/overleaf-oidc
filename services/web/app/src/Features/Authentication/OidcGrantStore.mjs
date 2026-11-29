import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  randomUUID,
} from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { OidcSessionExpired, OidcRenewalRequired } from './OidcClient.mjs'

// Separate from express-session to prevent concurrent request saves from
// overwriting a rotated refresh token. Use the same non-clustered Redis DB as
// sess:<sid>, so logout/revoke and refresh commits can be atomic.
export default class OidcGrantStore {
  constructor(redis, key) {
    this.redis = redis
    this.key = Buffer.from(key, 'base64')
    if (this.key.length !== 32)
      throw new Error('OIDC encryption key must be 32 bytes')
  }

  encrypt(sid, value) {
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', this.key, iv)
    cipher.setAAD(Buffer.from(sid))
    const encrypted = Buffer.concat([
      cipher.update(JSON.stringify(value)),
      cipher.final(),
    ])
    return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString(
      'base64'
    )
  }

  decrypt(sid, value) {
    const bytes = Buffer.from(value, 'base64')
    const decipher = createDecipheriv(
      'aes-256-gcm',
      this.key,
      bytes.subarray(0, 12)
    )
    decipher.setAAD(Buffer.from(sid))
    decipher.setAuthTag(bytes.subarray(12, 28))
    return JSON.parse(
      Buffer.concat([
        decipher.update(bytes.subarray(28)),
        decipher.final(),
      ]).toString()
    )
  }

  async create(sid, grant) {
    const ok = await this.redis.set(
      `oidc:grant:${sid}`,
      this.encrypt(sid, grant),
      'PX',
      Math.max(1, grant.deadline - Date.now()),
      'NX'
    )
    if (!ok) throw new Error('OIDC grant already exists')
  }

  async read(sid) {
    const value = await this.redis.get(`oidc:grant:${sid}`)
    if (!value) throw new OidcSessionExpired('Missing renewal')
    const grant = this.decrypt(sid, value)
    if (grant.deadline <= Date.now())
      throw new OidcSessionExpired('Renewal expired')
    return grant
  }

  async current(sid, refresh, { allowRefresh = true } = {}) {
    let grant = await this.read(sid)
    if (!allowRefresh) {
      if (grant.accessExpiresAt > Date.now()) return grant
      throw new OidcRenewalRequired('Renewal cookie required')
    }
    if (grant.accessExpiresAt > Date.now() + 30_000) return grant
    const lock = `oidc:lock:${sid}`
    const owner = randomUUID()
    const waitUntil = Date.now() + 12_000
    while (!(await this.redis.set(lock, owner, 'PX', 60_000, 'NX'))) {
      if (Date.now() >= waitUntil) throw new Error('OIDC renewal busy')
      await delay(50)
      grant = await this.read(sid)
      if (grant.accessExpiresAt > Date.now() + 30_000) return grant
    }
    try {
      // Another process may have refreshed between our first read and lock.
      grant = await this.read(sid)
      if (grant.accessExpiresAt > Date.now() + 30_000) return grant
      // A client without a refresh token can use the access token until expiry.
      if (!grant.refresh_token && grant.accessExpiresAt > Date.now())
        return grant
      grant = await refresh(grant)
      const ttl = grant.deadline - Date.now()
      if (ttl <= 0 || grant.accessExpiresAt <= Date.now()) {
        throw new OidcSessionExpired('Renewal expired')
      }
      const committed = await this.redis.eval(
        `
        if redis.call('get', KEYS[1]) ~= ARGV[1]
          or redis.call('exists', KEYS[2]) == 0
          or redis.call('exists', KEYS[3]) == 0 then return 0 end
        redis.call('set', KEYS[2], ARGV[2], 'PX', ARGV[3], 'XX')
        return 1
      `,
        3,
        lock,
        `oidc:grant:${sid}`,
        `sess:${sid}`,
        owner,
        this.encrypt(sid, grant),
        ttl
      )
      if (!committed)
        throw new OidcSessionExpired('Session revoked during renewal')
      return grant
    } catch (error) {
      // Also invalidate on uncertain refresh outcomes; never reuse old tokens.
      if (error instanceof OidcSessionExpired) {
        await this.redis.del(`oidc:grant:${sid}`, `sess:${sid}`)
      }
      throw error
    } finally {
      await this.redis.eval(
        `
        if redis.call('get', KEYS[1]) == ARGV[1] then
          return redis.call('del', KEYS[1]) end
        return 0
      `,
        1,
        lock,
        owner
      )
    }
  }
}
