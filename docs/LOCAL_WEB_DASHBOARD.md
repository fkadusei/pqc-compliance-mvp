# Local authenticated dashboard

`pqcscan-web` composes the built React dashboard with one explicitly selected evaluation identity profile, the opaque-session BFF and six exact control-plane read contracts, including separately authorized history/comparison and direct relationships. It is evaluation-only. It provides no pre-seeded session, browser bearer token or direct PostgreSQL access.

Source 0.55.0/ADRs 0115–0118 real-browser-qualifies local activation/login/current-password change/operator recovery, fresh session rotation and old-cookie denial over the versioned lifecycle core. It does not add peer-administrator management, MFA, LDAP/Active Directory configuration or general browser configuration mutations. Current JSON/environment setup remains deployment-operator configuration and must not be mistaken for the future organization admin console.

## What the local profile requires

- PostgreSQL migrations current and an application DSN for session metadata.
- A running PQCScan control-plane API with one organization-bound evaluation bearer.
- Exactly one identity profile: `oidc_authorization_code_pkce_v1` for standards-compliant HTTPS OIDC, or `local_password_evaluation_v1` for installer-provisioned local evaluation administrators.
- A TLS 1.3 server certificate valid for `127.0.0.1`, its private-key file with approved private permissions, and a public CA file trusted by the browser.
- The production frontend build under `web/dist/dashboard`.
- One protected non-secret configuration derived from `configs/pqcscan-web.evaluation.example.json` for OIDC or `configs/pqcscan-web.local-evaluation.example.json` for local evaluation.

PQCScan deliberately does not ship a credential-free synthetic identity provider or first-browser administrator. The synthetic OIDC issuer in automated tests is test code only; local administrators must be provisioned by the installer command.

## Build and prepare

From the repository root:

```bash
make build-web
cp configs/pqcscan-web.evaluation.example.json /absolute/private/pqcscan-web.json
chmod 600 /absolute/private/pqcscan-web.json
```

For OIDC, update the copy with canonical absolute paths, exact endpoints/client ID/provider subject, governed organization/application subject and sorted effective roles. For local evaluation, copy the local example, keep `oidc` and `governance` empty, and bind `local_identity.organization_id` exactly to the control-plane organization. Do not add secret fields; unknown or mixed-profile fields are rejected.

Supply the fixed evaluation secrets through the protected process environment. Local evaluation does not require or read the OIDC client secret:

```bash
export PQC_WEB_POSTGRES_DSN='set through your protected local environment'
export PQC_WEB_OIDC_CLIENT_SECRET='set through your protected local environment'
export PQC_WEB_CONTROL_PLANE_BEARER='set through your protected local environment'
```

Then run:

```bash
./bin/pqcscan-web run --config /absolute/private/pqcscan-web.json
```

Open `https://127.0.0.1:8443/`. The browser must trust the configured local CA. OIDC follows the configured redirect. Local users first consume their installer credential at `/auth/local/activate`, then use `/auth/login`. Both profiles return the same Secure opaque `__Host-` session/CSRF cookies and read the exact organization through the BFF and control-plane API.

## Expected behavior

- `/` serves the built UI with no-store HTML and strict CSP.
- Hashed `/assets/*` build files use immutable cache policy.
- `/auth/*` and `/v1/dashboard/*` never fall through to static content.
- `/livez` reports process liveness; `/readyz` closes when PostgreSQL is unavailable.
- No OAuth token or control-plane bearer reaches the browser.
- Unknown, expired or revoked sessions receive a generic unauthenticated response.
- Restarting the OIDC evaluation process loses in-memory token custody and requires authentication again. Local sessions remain valid only while the PostgreSQL account, principal, credential version and session remain current; pending one-time forms fail closed across restart.

## Automated qualification

With disposable PostgreSQL DSNs loaded, `make postgres-test` includes both web lifecycles. `TestPostgresPQCScanWebLifecycle` proves real OIDC discovery, PKCE, code exchange, signed identity, PostgreSQL session creation and logout. `TestPostgresLocalPQCScanWebLifecycle` proves one-use TLS activation, password login, source/account controls, Secure cookies, logout and session survival through web-process restart.

The opt-in browser completion gate additionally builds the real React bundle, completes OIDC in a configured local browser, and submits the real local login form under Chrome. It requires `Referrer-Policy: same-origin`, exact HTTPS Origin, same-origin Fetch Metadata, secure form cookie, exact field names and a `303` result while password bytes remain in a private test file:

```bash
make test-local-web-browser PQC_WEB_BROWSER_BINARY='/absolute/path/to/your/browser'
```

This local profile does not qualify production OIDC/SAML, durable token custody, delegated BFF identity, trusted proxies, public browser certificates, HA, upgrades, supported browsers or a signed matched artifact.
