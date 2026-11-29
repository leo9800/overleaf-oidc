# Proposed OIDC SSO for Community Edition

This patch targets upstream commit
`e039ad26c5bf5422eb57b89fc7e57c75055e631d` and adds an optional confidential
OIDC client to the existing web backend. It is a reviewable implementation
proposal, not a release that has been tested against a complete CE deployment.
It uses the repository's current Node 24 and Yarn 4 setup. Older releases with
different authentication/session code need a backport.

## Flow and terminology

The intended flow is **authorization code with a confidential client and S256
PKCE**. “Implicit” is a different OAuth flow and should be disabled. The callback
receives `code`, `state`, and possibly the authorization-response issuer; the
backend exchanges the code for access, ID, and refresh tokens. Tokens are never
returned to frontend JavaScript, put in browser storage, or used as cookies.

Overleaf already has a backend and Passport/Redis sessions. The patch retains
its local authorization, audit hooks, user-session tracking, CSRF checks, and
login-time session-ID regeneration. There is no architectural reason to move
the OAuth client to the frontend. Internal editor services continue to use the
existing Overleaf session and authorization mechanisms, rather than accepting
the IdP's access token as an Overleaf API credential.

1. `GET /login/oidc` creates a five-minute, single-use, session-bound transaction
   containing state, nonce, and the PKCE verifier, then redirects to the IdP.
2. `GET /login/oidc/callback` atomically consumes that transaction and exchanges
   the code using client authentication plus the verifier.
3. `openid-client` validates the authorization response and ID-token claims.
   Signature checking against the discovered JWKS is explicitly enabled. This
   initial patch accepts RS256 ID tokens.
4. The backend resolves `(issuer, subject)`, runs the existing login pipeline,
   and saves an encrypted token record under the regenerated session ID.
5. Normal HTTP requests check that record before Passport/session authorization.
   Within 30 seconds of access expiry, the backend attempts refresh if the
   renewal cookie is present. Expired access is never accepted without refresh.
6. A same-origin browser heartbeat returns only an expiry timestamp. It helps
   refresh an open editor tab. The real-time service rejects expired handshakes
   and checks established sockets at expiry or every 15 seconds, whichever is
   sooner. It disconnects expired/revoked sockets; it never handles OAuth tokens.

Access tokens can be opaque. Their lifetime comes from the trusted token
endpoint's `expires_in`; this is not inferred from an unverified JWT payload.
Expiry is conservatively anchored before the token request, so network and
account-provisioning delays do not extend token lifetime.
Overleaf validates the ID token for authentication and does not independently
introspect an access token that it does not use as a resource-server credential.

## Cookie lifetime and renewal

An expired cookie is no longer sent by a browser. Consequently, expiring the
only session identifier at access-token expiry would make later server-side
refresh impossible. This implementation meets the short-cookie requirement
with two opaque, signed cookies:

| Cookie | Lifetime | Attributes and purpose |
| --- | --- | --- |
| Existing `overleaf.sid` (or configured name) | Access-token expiry, capped by the absolute session deadline | Secure, HttpOnly, host-only, SameSite=Lax; Lax permits the top-level IdP callback |
| `__Host-overleaf.oidc-renewal` | Bounded renewal deadline | Secure, HttpOnly, Path=/, no Domain, SameSite=Strict; contains a purpose-prefixed session identifier, not a refresh token |

Only the renewal cookie can authorize a refresh. Replaying an expired primary
cookie alone cannot extend access. A request without the renewal cookie can
use still-valid access, but cannot renew it. SameSite=Strict also means an
initial navigation from another site may need a subsequent same-origin request
to restore a session whose primary cookie has expired.

Redis retains the session and its CSRF secret until the renewal deadline,
independently of the primary cookie. This specifically overrides
`connect-redis` 6's cookie-derived TTL in all of the custom store's write paths.
The existing session store's NX/XX protections remain in place. Cookie touch
operations preserve absolute token expiry, including with rolling sessions.

The deadline is the minimum of the configured maximum session age (eight hours
by default) and a provider-supplied refresh expiry when available. It never
extends through refresh rotation. If no refresh token is issued, the deadline
is access-token expiry and no renewal cookie is issued. IdP session policy can
reject renewal earlier; this triggers a new login.

A simpler alternative is one opaque cookie lasting until the refresh/session
deadline, with access expiry enforced in server state. That is the usual BFF
design, but it does not give the cookie the requested access-token lifetime.

## Token rotation, revocation, and account mapping

Tokens live in AES-256-GCM authenticated ciphertext in a separate Redis record,
bound to the session ID through associated data. They are not fields of the
Express session, so concurrent session saves cannot restore an old refresh
token. The encryption key must be identical on all web workers.

Refresh uses a Redis lock shared by workers, rereads the token record after
locking, and atomically commits only if the lock, token record, and session
still exist. Logout and “remove other sessions” delete the session and token
record atomically. An in-flight refresh cannot recreate a revoked session.
Provider failures, invalid refreshed claims, and uncertain refresh outcomes
fail closed. A worker crash after consuming a rotating refresh token can still
require a new login; the patch does not retry an ambiguous token exchange.

Accounts are identified by both `oidc.issuer` and `oidc.subject`, protected by a
partial unique MongoDB index. The patch never automatically links an existing
account by email or username, never changes an existing email based on a login,
and never maps provider claims to administrator permissions.

Automatic provisioning is off by default. When enabled, it requires
`email_verified: true`; an email belonging to an existing account still requires
administrator linking. Existing unique email indexes protect provisioning
races. Run the new identity-index migration before enabling OIDC.

An administrator can explicitly link a previously verified identity to an
existing account, for example in `mongosh` against the correct CE database:

```javascript
db.users.updateOne(
  { _id: ObjectId('REPLACE_WITH_EXISTING_USER_ID'), 'oidc.issuer': { $exists: false } },
  { $set: { oidc: {
    issuer: 'https://sso.example.org/realms/example',
    subject: 'REPLACE_WITH_ACTUAL_OIDC_SUBJECT'
  } } }
)
```

Verify that exactly one account was updated. Obtain the actual OIDC `sub` for
this client; do not assume a username, email, or provider UI identifier is its
subject.

## Example deployment

Use HTTPS for both Overleaf and the IdP, configure trusted reverse-proxy
handling, and use Redis 6.2+ without Redis Cluster for the session database. All
web workers must share the same session secret, encryption key, and settings.
The existing `cookieSessionLength` must be at least the configured maximum
OIDC session age. Domain-scoped session cookies are rejected when OIDC is on.

```dotenv
OVERLEAF_SITE_URL=https://overleaf.example.org
OVERLEAF_SECURE_COOKIE=true
OVERLEAF_OIDC_ENABLED=true
OVERLEAF_OIDC_ISSUER=https://sso.example.org/realms/example
OVERLEAF_OIDC_CLIENT_ID=overleaf
OVERLEAF_OIDC_CLIENT_SECRET=REPLACE_WITH_CLIENT_SECRET
OVERLEAF_OIDC_CLIENT_AUTH_METHOD=client_secret_basic
OVERLEAF_OIDC_SCOPE=openid profile email
OVERLEAF_OIDC_TOKEN_ENCRYPTION_KEY=REPLACE_WITH_BASE64_ENCODED_32_RANDOM_BYTES
OVERLEAF_OIDC_MAX_SESSION_AGE_SECONDS=28800
OVERLEAF_OIDC_AUTO_PROVISION=false
```

Generate the encryption key once with `openssl rand -base64 32` and store it as
a deployment secret. Replacing it invalidates the readability of existing token
records; plan key rotation with session invalidation. Do not put these example
secret placeholders into a running deployment.

For Keycloak, enable client authentication and Standard Flow, disable Implicit
Flow and Direct Access Grants, require PKCE S256, and register exactly:

```text
https://overleaf.example.org/login/oidc/callback
```

Configure RS256 signing and `client_secret_basic`, or select
`client_secret_post` on both sides. Issue refresh tokens under a bounded realm
session policy. `offline_access` is not requested by default. If enabling JIT,
configure and verify the `email` and `email_verified` claims.

Apply to a clean checkout of the pinned base:

```bash
git apply --check /path/to/overleaf-ce-oidc-bff.patch
git apply /path/to/overleaf-ce-oidc-bff.patch
yarn install
yarn workspace @overleaf/migrations migrations migrate -t server-ce
```

Use the normal CE image build/deployment workflow to include the changed web
service, real-time service, public script, and Pug views. Copying only the new
authentication files into an existing image is insufficient. The dependency
change narrows the existing global `jose` 4 pin so `openid-client` can use its
required `jose` 6 dependency without changing Overleaf's own `jose` 4 use.

## Validation and scope

The focused tests cover real RSA ID-token verification with a mocked HTTPS
provider transport, state/nonce/issuer/audience/expiry rejection, S256 generation,
confidential client authentication, refresh identity checks, authenticated token
encryption, and callback replay. Opt-in integration tests use actual Redis Lua
scripts and actual Express/Passport/CSRF/session middleware, including primary
cookie removal, concurrent rotation, expired-cookie replay, and logout races.
The real-time tests cover handshake and established-socket expiration.

In a configured checkout, run the new web tests with a dedicated disposable
Redis instance and the real-time session tests:

```bash
OIDC_TEST_REDIS_URL=redis://127.0.0.1:6379/15 \
  yarn workspace @overleaf/web test:unit test/unit/src/Authentication/OidcBff.test.mjs
yarn workspace @overleaf/real-time test:unit run test/unit/js/SessionSockets.test.js
```

The proposal passed 49 focused tests in an isolated Node 24 harness using the
actual changed session store and Redis 7.4. The final run used Express 4.22.1,
express-session 1.17.2, Passport 0.6.0, and the upstream Express/body-parser/csurf
patches with `REQ_LOCKDOWN_MODE=throw`. It has not run the entire upstream
suite, the complete application build, MongoDB migration/provisioning integration,
or a real-browser Keycloak deployment. Those remain release acceptance work.
Also verify cookie handling behind your proxy, multi-worker behavior, reconnect
UX, provider key rotation, and callback-query redaction in proxy/access logs.

SSO is additive: local login/password reset behavior is retained. This patch
does not implement an SSO-only policy, a linking UI, role/group synchronization,
provider logout/revocation, RP-initiated logout, or OIDC back-channel logout.
Local logout deletes local credentials; logging out at the IdP is observed at
the next failed refresh, rather than through a pushed logout event. Once local
refresh fails, the existing disconnected editor UI remains available without
automatically reloading potentially unsaved work.

## References

- [Overleaf OIDC request, issue 1005](https://github.com/overleaf/overleaf/issues/1005).
- [ErikMichelson's OIDC fork](https://github.com/ErikMichelson/overleaf-oidc), inspected
  at `577c53d051d6cc33e6265b45dbd65b597b017994`: useful Passport/login integration
  reference, rather than a refresh/session-lifetime implementation to transplant.
- [openid-client authorization-code checks](https://github.com/panva/openid-client/blob/main/docs/interfaces/AuthorizationCodeGrantChecks.md).
- [Explicit ID-token JWS verification](https://github.com/panva/openid-client/blob/main/docs/functions/enableNonRepudiationChecks.md).
- [RFC 10017, browser-based OAuth applications](https://www.rfc-editor.org/rfc/rfc10017.html),
  particularly the BFF and refresh-token/session-lifetime sections.
