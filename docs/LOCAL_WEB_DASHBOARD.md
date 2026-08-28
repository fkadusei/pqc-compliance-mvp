# Local authenticated dashboard

`pqcscan-web` composes the built React dashboard with the existing OIDC/session/BFF and six exact control-plane read contracts, including separately authorized history/comparison and direct relationships. It is evaluation-only. It does not provide a development login, pre-seeded session, browser bearer token or direct PostgreSQL access.

It also does not yet provide an administration page, local username/password browser login, LDAP/Active Directory configuration or browser configuration mutations. Source 0.52.0/ADR 0114 build only the local installer/verifier/PostgreSQL foundation; `PQC-043C1B` remains required before an activation file can create a browser session. Current JSON/environment setup remains deployment-operator configuration and must not be mistaken for the future organization admin console.

## What the local profile requires

- PostgreSQL migrations current and an application DSN for session metadata.
- A running PQCScan control-plane API with one organization-bound evaluation bearer.
- A standards-compliant HTTPS OIDC provider/client configured for authorization code, PKCE S256 and the exact redirect `https://127.0.0.1:8443/auth/callback`.
- A TLS 1.3 server certificate valid for `127.0.0.1`, its private-key file with approved private permissions, and a public CA file trusted by the browser.
- The production frontend build under `web/dist/dashboard`.
- One protected non-secret configuration derived from `configs/pqcscan-web.evaluation.example.json`.

PQCScan deliberately does not ship a credential-free synthetic identity provider for interactive use. The synthetic OIDC issuer in automated tests is test code only.

## Build and prepare

From the repository root:

```bash
make build-web
cp configs/pqcscan-web.evaluation.example.json /absolute/private/pqcscan-web.json
chmod 600 /absolute/private/pqcscan-web.json
```

Update the copy with canonical absolute paths, the exact OIDC endpoints/client ID/provider subject, the governed organization/application subject and sorted effective roles. Do not add secret fields; unknown fields are rejected.

Supply the three required evaluation secrets through the fixed process environment. Avoid command-line arguments and shell history:

```bash
export PQC_WEB_POSTGRES_DSN='set through your protected local environment'
export PQC_WEB_OIDC_CLIENT_SECRET='set through your protected local environment'
export PQC_WEB_CONTROL_PLANE_BEARER='set through your protected local environment'
```

Then run:

```bash
./bin/pqcscan-web run --config /absolute/private/pqcscan-web.json
```

Open `https://127.0.0.1:8443/`. The browser must trust the configured local CA. Selecting sign-in follows the real OIDC redirect and returns Secure `__Host-` cookies. The UI then reads the exact organization through the BFF and control-plane API.

## Expected behavior

- `/` serves the built UI with no-store HTML and strict CSP.
- Hashed `/assets/*` build files use immutable cache policy.
- `/auth/*` and `/v1/dashboard/*` never fall through to static content.
- `/livez` reports process liveness; `/readyz` closes when PostgreSQL is unavailable.
- No OAuth token or control-plane bearer reaches the browser.
- Unknown, expired or revoked sessions receive a generic unauthenticated response.
- Restarting the evaluation process loses in-memory token custody; users must authenticate again.

## Automated qualification

With disposable PostgreSQL DSNs loaded, `make postgres-test` includes `TestPostgresPQCScanWebLifecycle`. It uses a test-only TLS OIDC issuer and proves real discovery, PKCE, code exchange, client authentication, signed ID-token/nonce/issuer/audience verification, PostgreSQL session creation, Secure cookies, portfolio/detail reads, CSRF logout and revoked-session denial.

The opt-in browser completion gate additionally builds the real React bundle, launches the configured local browser through `/auth/login`, requires a bounded dashboard screenshot and verifies that the browser created exactly one active PostgreSQL session through OIDC:

```bash
make test-local-web-browser PQC_WEB_BROWSER_BINARY='/absolute/path/to/your/browser'
```

This local profile does not qualify production OIDC/SAML, durable token custody, delegated BFF identity, trusted proxies, public browser certificates, HA, upgrades, supported browsers or a signed matched artifact.
