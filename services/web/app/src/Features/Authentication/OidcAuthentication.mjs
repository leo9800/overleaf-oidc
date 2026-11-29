import { randomUUID } from 'node:crypto'
import { promisify } from 'node:util'
import Settings from '@overleaf/settings'
import { expressify } from '@overleaf/promise-utils'
import UserSessionsRedis from '../User/UserSessionsRedis.mjs'
import { User } from '../../models/User.mjs'
import UserCreator from '../User/UserCreator.mjs'
import AuthenticationController from './AuthenticationController.mjs'
import AuthenticationManager from './AuthenticationManager.mjs'
import SessionManager from './SessionManager.mjs'
import createOidcIntegration, {
  clearRenewalCookie,
} from './OidcIntegration.mjs'
import { OidcSessionExpired } from './OidcClient.mjs'
import { overleafLoginRateLimiter } from '../../infrastructure/RateLimiter.mjs'
import RateLimiterMiddleware from '../Security/RateLimiterMiddleware.mjs'

let integration
if (Settings.oidc?.enabled) {
  if (
    !Number.isSafeInteger(Settings.oidc.maxSessionAge) ||
    Settings.oidc.maxSessionAge <= 0 ||
    Settings.oidc.maxSessionAge > Settings.cookieSessionLength
  ) {
    throw new Error(
      'OIDC maximum session age must be positive and no longer than cookieSessionLength'
    )
  }
  if (
    !Settings.secureCookie ||
    Settings.cookieDomain ||
    Settings.sameSiteCookie !== 'lax'
  ) {
    throw new Error(
      'OIDC requires Secure, host-only, SameSite=Lax session cookies'
    )
  }
  if ((Settings.redis.websessions || Settings.redis.web).cluster) {
    throw new Error(
      'OIDC session storage currently requires non-clustered Redis'
    )
  }
  const redirectUri = new URL('/login/oidc/callback', Settings.siteUrl).href
  integration = createOidcIntegration(
    {
      ...Settings.oidc,
      redirectUri,
      cookieName: Settings.cookieName,
      sessionSecret: Settings.security.sessionSecret,
    },
    {
      redis: UserSessionsRedis.client(),
      async resolveUser(claims) {
        const identity = { issuer: claims.iss, subject: claims.sub }
        let user = await User.findOne({
          'oidc.issuer': identity.issuer,
          'oidc.subject': identity.subject,
        }).exec()
        if (!user && Settings.oidc.autoProvision) {
          if (
            claims.email_verified !== true ||
            typeof claims.email !== 'string' ||
            AuthenticationManager.validateEmail(claims.email)
          ) {
            throw new OidcSessionExpired(
              'Verified email required for provisioning'
            )
          }
          // Existing users are linked only by an administrator, never by email.
          // The unique email and identity indexes also serialize concurrent JIT.
          if (
            await User.exists({ 'emails.email': claims.email.toLowerCase() })
          ) {
            throw new OidcSessionExpired(
              'Account must be linked by an administrator'
            )
          }
          try {
            user = await UserCreator.promises.createNewUser(
              {
                oidc: identity,
                email: claims.email.toLowerCase(),
                first_name:
                  typeof claims.given_name === 'string'
                    ? claims.given_name.slice(0, 255)
                    : '',
                last_name:
                  typeof claims.family_name === 'string'
                    ? claims.family_name.slice(0, 255)
                    : '',
                holdingAccount: false,
                analyticsId: randomUUID(),
              },
              { confirmedAt: new Date() }
            )
          } catch (error) {
            if (error.code !== 11000) throw error
            user = await User.findOne({
              'oidc.issuer': identity.issuer,
              'oidc.subject': identity.subject,
            }).exec()
          }
        }
        if (!user || user.suspended || user.holdingAccount)
          throw new OidcSessionExpired('Account unavailable')
        return user
      },
      async refreshUser(session, grant) {
        const user = await User.findOne({
          _id: SessionManager.getLoggedInUserId(session),
          'oidc.issuer': grant.issuer,
          'oidc.subject': grant.subject,
          suspended: { $ne: true },
          holdingAccount: { $ne: true },
        }).exec()
        if (!user) throw new OidcSessionExpired('Account unavailable')
      },
      finishLogin(user, req, res, options) {
        AuthenticationController.setAuditInfo(req, { method: 'OIDC login' })
        req.user_info = { auth_provider: 'oidc' }
        return AuthenticationController.promises.finishLogin(
          user,
          req,
          res,
          options
        )
      },
    }
  )
}

export default {
  bootstrap: integration?.bootstrap || ((_req, _res, next) => next()),
  middleware: expressify(async (req, res, next) => {
    if (integration) return integration.middleware(req, res, next)
    if (!req.session?.oidc) return next()
    // Disabling OIDC must not make previously issued sessions bypass expiry.
    await promisify(req.session.destroy.bind(req.session))()
    clearRenewalCookie(res)
    res.sendStatus(401)
  }),
  apply(router) {
    if (!integration) return
    for (const path of [
      '/login/oidc',
      '/login/oidc/callback',
      '/login/oidc/session',
    ]) {
      AuthenticationController.addEndpointToLoginWhitelist(path)
    }
    router.get(
      '/login/oidc',
      RateLimiterMiddleware.rateLimit(overleafLoginRateLimiter),
      expressify(integration.login)
    )
    router.get('/login/oidc/callback', expressify(integration.callback))
    router.get('/login/oidc/session', integration.status)
  },
  clearRenewal(res) {
    if (res && Settings.oidc?.enabled) clearRenewalCookie(res)
  },
}
