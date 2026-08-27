# ADR 0105: First OIDC BFF and evaluation token-custody path

## Status

Accepted and built for `PQC-043B2`. The exact loopback-TLS path is locally qualified with disposable PostgreSQL 17 and explicitly selected evaluation memory adapters. No production identity provider, production token-custody adapter, deployable `pqcscan-web` listener/image, trusted-proxy HTTP adapter, provider logout integration or frontend is production qualified by this decision.

## Context

ADR 0104 selected a static browser application behind a confidential Go BFF. `PQC-043A` built provider-neutral identity, session, custody, gateway and role contracts. `PQC-043B1` added forced-RLS safe session metadata without cookie or provider-token bodies. The platform still lacked an executable browser login path and could not prove that OIDC code exchange, server-side governance resolution, token custody, hardened cookies, CSRF and logout compose without moving authority or credentials into the browser or PostgreSQL.

The first executable must remain cloud-free and testable while production identity and custody infrastructure are unavailable. Evaluation adapters must be unmistakable, bounded and impossible to select in production mode. Hand-written JWT or JWKS verification, provider-controlled endpoint discovery, implicit algorithm selection, redirect following and browser-held tokens are unacceptable.

## Decision

### OIDC adapter

`internal/identityprovider/oidc` uses the maintained `github.com/coreos/go-oidc/v3/oidc` verifier and `golang.org/x/oauth2` code exchange behind `webaccess.IdentityProvider`.

- The adapter is fixed as `evaluation-only`; production mode rejects it.
- Issuer, authorization endpoint, token endpoint, JWKS URI, client ID, redirect URI, scopes, authentication strength and asymmetric ID-token signing algorithms are server configuration.
- Discovery must exactly reproduce the configured issuer and endpoints and advertise PKCE `S256` plus every configured signing algorithm.
- The adapter permits only explicit `RS256`, `PS256`, `ES256` or `EdDSA` ID-token algorithms in this profile. `none`, symmetric ID-token algorithms, unknown algorithms and library defaults are rejected.
- Its HTTP transport allows only the exact discovery, JWKS and token URLs with exact methods, response-size bounds, timeout and redirect refusal.
- Authorization uses one-time 256-bit state, nonce and PKCE verifier. `plain` PKCE is never accepted.
- Completion verifies JWKS signature, exact issuer, audience, expiry, nonce and `at_hash` when present before producing an external identity. Provider claims never supply PQCScan tenant or role authority.
- Authorization codes, ID tokens, client secrets and provider errors never enter session metadata, audit, reports or browser-readable storage.

The current adapter uses a client secret held in process memory for evaluation. Approved production client authentication and secret custody require a separately qualified adapter/profile without fallback.

### Login intent and token custody

`internal/authintent/memory` is a bounded one-time evaluation login-intent store. It binds state to an independent `__Host-` login cookie correlation, nonce, PKCE verifier, fixed return-route identifier and ten-minute maximum lifetime. Exact consumption removes the intent; replay, expiry, wrong browser binding and capacity exhaustion fail closed.

`internal/sessioncustody/memory` is a bounded evaluation token-custody adapter. It binds each opaque reference to the exact organization, session digest and provider, rejects cross-authority reads/deletes, closes expiry and never falls back. It retains provider token bodies in process memory and therefore cannot support a production-qualified deployment.

Production mode performs exact named selection for identity, intent and custody adapters. If any configured adapter is missing, evaluation-only, invalid or unavailable, construction fails. There is no production-to-evaluation fallback.

### HTTP BFF boundary

`internal/webbff` implements four fixed browser routes:

1. `GET /auth/login` accepts only a fixed return-route identifier and creates one-time state, nonce, login binding and PKCE material.
2. `GET /auth/callback` accepts exactly one code and state, consumes the browser-bound intent once, completes OIDC, resolves a governed principal, stores tokens in custody, creates safe session metadata and issues fresh cookies.
3. `GET /auth/session` locates the session by its labelled digest and revalidates current organization, subject, roles and revocation version server-side.
4. `POST /auth/logout` requires exact Origin, same-origin fetch metadata when present, a custom CSRF header and a matching non-bearer CSRF correlation cookie. It revokes PostgreSQL metadata before deleting custody and clearing browser cookies.

The session cookie is `__Host-pqcscan-session`, Secure, HttpOnly, SameSite Strict, path `/`, no Domain and absolute-expiry bounded. The separate `__Host-pqcscan-csrf` value is browser-readable only so the same-origin client can echo it; PostgreSQL stores only its purpose-labelled SHA3-384 digest. The short login cookie is Secure, HttpOnly and SameSite Lax so an OIDC top-level callback can return it.

All responses are `no-store`, frame denied and protected by fixed CSP, content-type, referrer and permissions headers. Unknown paths, methods, query keys, duplicate cookies, identity headers, forwarded headers, host/scheme mismatch and untrusted route classes fail with fixed secret-free errors. The first HTTP adapter supports direct TLS and loopback TLS evaluation; trusted-proxy identity remains behind the existing gateway contract until a concrete authenticated proxy adapter is built.

### Session schema compatibility

Migration 028 adds a purpose-labelled CSRF digest and session schema `1.1.0`. Historical `1.0.0` rows are retained for audit/upgrade safety but cannot authenticate after the new boundary activates. No bearer cookie, CSRF bearer, authorization code, access token, refresh token, ID token, client secret or SAML response column is added. Session rotation must replace the session key, CSRF digest and custody reference.

### Failure ordering

- OIDC, governance or custody failure creates no session.
- If custody succeeds but metadata creation fails, the BFF attempts cancellation-independent custody deletion and returns a closed error without issuing cookies.
- Current role, organization, subject or revocation-version mismatch revokes the session and deletes its custody reference before denying use.
- Logout revokes database authority before custody deletion. A cleanup failure leaves the session unusable and returns an operator-visible fixed failure instead of restoring authority.

## Alternatives considered

### Browser OAuth client with local or session storage

Rejected because XSS or extension compromise would directly expose bearer credentials and because the browser would cross the selected trust boundary.

### Hand-written JWT/JWKS validation

Rejected because algorithm confusion, claim-validation omissions, key rotation and parser edge cases are security-critical and already handled by a maintained focused library.

### Evaluation fallback when production custody is unavailable

Rejected. It would silently move high-value credentials into unapproved memory custody and invalidate deployment assurance.

### Persist PKCE verifier or provider tokens in PostgreSQL

Rejected. PostgreSQL remains the safe metadata store, not the identity-provider secret store.

### Mark the evaluation OIDC adapter as production

Rejected. Live provider conformance, approved client-authentication custody, HA intent/custody, refresh, logout/revocation, telemetry, gateway and recovery evidence do not yet exist.

## Consequences

- PQCScan now has a locally executable, browser-shaped OIDC/BFF session path without browser or PostgreSQL token storage.
- Safe metadata, identity protocol and token custody remain replaceable interfaces.
- Session schema 1.0.0 is deliberately invalidated for authentication and users must log in again after activation.
- A production `pqcscan-web` executable/image, durable production intent/custody adapters, approved OIDC/SAML identity, provider logout/refresh, authenticated trusted-proxy transport, HA/outage/recovery and frontend browser qualification remain separate work.
- `PQC-045A` can now scaffold the locked frontend against a real same-origin session contract while production identity qualification proceeds independently.
