import * as oidc from 'openid-client'

export class OidcSessionExpired extends Error {}
export class OidcRenewalRequired extends Error {}

// OAuth tokens are opaque to Overleaf. In particular, do not decode an access
// token as if it were an ID token: many providers issue opaque access tokens.
export function accessExpiry(tokens, now = Date.now()) {
  if (
    typeof tokens.access_token !== 'string' ||
    !tokens.access_token ||
    typeof tokens.token_type !== 'string' ||
    tokens.token_type.toLowerCase() !== 'bearer' ||
    !Number.isFinite(tokens.expires_in) ||
    tokens.expires_in <= 0
  ) {
    throw new OidcSessionExpired('Invalid token lifetime')
  }
  return now + tokens.expires_in * 1000
}

export default class OidcClient {
  #configuration

  constructor(settings) {
    this.settings = settings
    for (const value of [settings.issuer, settings.redirectUri]) {
      const url = new URL(value)
      if (
        url.protocol !== 'https:' ||
        url.username ||
        url.password ||
        url.hash ||
        url.search
      ) {
        throw new Error('OIDC requires fixed HTTPS issuer and callback URLs')
      }
    }
    if (!settings.clientId || !settings.clientSecret) {
      throw new Error('OIDC requires confidential client credentials')
    }
    if (!settings.scope.split(/\s+/).includes('openid')) {
      throw new Error('OIDC scope must include openid')
    }
    if (
      !['client_secret_basic', 'client_secret_post'].includes(
        settings.clientAuthMethod
      )
    ) {
      throw new Error('Unsupported OIDC client authentication method')
    }
  }

  async configuration() {
    if (!this.#configuration) {
      const auth =
        this.settings.clientAuthMethod === 'client_secret_basic'
          ? oidc.ClientSecretBasic(this.settings.clientSecret)
          : oidc.ClientSecretPost(this.settings.clientSecret)
      this.#configuration = oidc
        .discovery(
          new URL(this.settings.issuer),
          this.settings.clientId,
          { id_token_signed_response_alg: 'RS256' },
          auth,
          { timeout: 10, execute: [oidc.enableNonRepudiationChecks] }
        )
        .catch(error => {
          this.#configuration = undefined
          throw error
        })
    }
    return this.#configuration
  }

  async begin() {
    const transaction = {
      state: oidc.randomState(),
      nonce: oidc.randomNonce(),
      verifier: oidc.randomPKCECodeVerifier(),
      createdAt: Date.now(),
    }
    const url = oidc.buildAuthorizationUrl(await this.configuration(), {
      response_type: 'code',
      response_mode: 'query',
      redirect_uri: this.settings.redirectUri,
      scope: this.settings.scope,
      state: transaction.state,
      nonce: transaction.nonce,
      code_challenge: await oidc.calculatePKCECodeChallenge(
        transaction.verifier
      ),
      code_challenge_method: 'S256',
    })
    return { transaction, url }
  }

  async exchange(url, transaction) {
    if (!transaction || Date.now() - transaction.createdAt > 300_000) {
      throw new OidcSessionExpired('Login transaction expired')
    }
    return oidc.authorizationCodeGrant(await this.configuration(), url, {
      expectedState: transaction.state,
      expectedNonce: transaction.nonce,
      pkceCodeVerifier: transaction.verifier,
      idTokenExpected: true,
    })
  }

  async refresh(grant) {
    if (!grant.refresh_token || grant.deadline <= Date.now()) {
      throw new OidcSessionExpired('Renewal expired')
    }
    let tokens
    const requestedAt = Date.now()
    try {
      tokens = await oidc.refreshTokenGrant(
        await this.configuration(),
        grant.refresh_token
      )
    } catch (error) {
      // A transport failure may have consumed a rotating refresh token. Never
      // retry that token: fail closed and start a new authorization-code flow.
      throw new OidcSessionExpired('Renewal failed')
    }
    const claims = tokens.claims()
    if (
      claims &&
      (claims.sub !== grant.subject || claims.iss !== grant.issuer)
    ) {
      throw new OidcSessionExpired('Renewal identity changed')
    }
    if (
      claims &&
      ((claims.nonce !== undefined && claims.nonce !== grant.nonce) ||
        (claims.auth_time !== undefined && claims.auth_time !== grant.authTime))
    ) {
      throw new OidcSessionExpired('Renewal authentication changed')
    }
    let deadline = grant.deadline
    if (Number.isFinite(tokens.refresh_expires_in)) {
      deadline = Math.min(
        deadline,
        requestedAt + tokens.refresh_expires_in * 1000
      )
    }
    return {
      ...grant,
      access_token: tokens.access_token,
      id_token: tokens.id_token || grant.id_token,
      refresh_token: tokens.refresh_token || grant.refresh_token,
      accessExpiresAt: Math.min(deadline, accessExpiry(tokens, requestedAt)),
      deadline,
    }
  }
}
