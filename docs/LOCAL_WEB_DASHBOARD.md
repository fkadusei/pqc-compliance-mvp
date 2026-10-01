# Local authenticated dashboard

`pqcscan-web` composes the built React dashboard with one explicitly selected evaluation identity profile, the opaque-session BFF, six exact dashboard reads and the separate role-scoped administration status contract. It is evaluation-only. It provides no pre-seeded session, browser bearer token or direct PostgreSQL access.

Source 0.61.1 retains the locally qualified activation/login/password/recovery and peer-administrator lifecycle, authoritative administration status and the protected manual launcher. ADR 0126 adds explicit scope/role labels plus a separate evaluation platform-operator identity so worker/collector health can be inspected manually without granting it to organization administrators. It does not add production MFA, LDAP/Active Directory configuration or general browser configuration mutations.

## One-command manual environment

For routine manual UI testing, keep a protected repository `.env` with the PostgreSQL values from `.env.example`, start Docker Desktop, and run from the repository root:

```bash
./scripts/start-local-web.sh
```

The launcher builds the current API/database/web binaries and frontend, starts localhost PostgreSQL, applies migrations, provisions the stable `pqcscan-local` identity partition, one organization administrator and one exact-role platform operator, generates distinct organization/platform internal API bearers, creates a 30-day ECDSA P-384 local CA/server certificate, and starts the API on `127.0.0.1:18080` plus the browser service on `https://127.0.0.1:8443`. It prints no database password, bearer, private key or activation value.

On first use, copy the pending activation value to the macOS clipboard without displaying it:

```bash
./scripts/start-local-web.sh activation
```

Open `https://127.0.0.1:8443/auth/local/activate`, paste the value, choose the local administrator password, then remove the consumed file and clear the clipboard:

```bash
./scripts/start-local-web.sh clear-activation
```

After activation, use `https://127.0.0.1:8443/auth/login`. The dashboard is `/` and the administration shell is `/admin`.

For the separate platform-health persona, use an isolated browser profile or sign out first. Copy its independent activation without displaying it:

```bash
./scripts/start-local-web.sh platform-activation
```

Open the URL printed by the command, use username `platform.operator`, choose a different test password and activate. Then remove that activation file and clear the clipboard:

```bash
./scripts/start-local-web.sh clear-platform-activation
```

The platform operator returns to `/admin`, where the page clearly says `Platform operations` and includes Workers and Collectors. It cannot read the customer portfolio, policies, evidence or organization-administrator page. The organization administrator page clearly says `Organization administration` and explains why deployment-wide services are not shown.

Useful lifecycle commands are:

```bash
./scripts/start-local-web.sh status
./scripts/start-local-web.sh stop
```

`start` is idempotent while both owned processes are running. `stop` terminates only PIDs whose process command matches the exact repository API/web binary; it never forcibly kills another process and deliberately leaves PostgreSQL running so manual data persists. If ports are occupied by an unowned process, startup fails instead of taking over. Override the default ports only with `PQC_LOCAL_WEB_API_PORT` and `PQC_LOCAL_WEB_PORT`.

Protected runtime state lives under the ignored `.local/manual-web` directory with `0700`/`0600` permissions. The generated CA is evaluation-only and is not installed into the operating-system trust store automatically. Review it before trusting it in an isolated browser profile. This launcher is not a production deployment profile.

## What the local profile requires

- PostgreSQL migrations current and an application DSN for session metadata.
- A running PQCScan control-plane API with one organization-bound evaluation bearer.
- Exactly one identity profile: `oidc_authorization_code_pkce_v1` for standards-compliant HTTPS OIDC, or `local_password_evaluation_v1` for separately provisioned local evaluation organization/platform personas.
- A TLS 1.3 server certificate valid for `127.0.0.1`, its private-key file with approved private permissions, and a public CA file trusted by the browser.
- The production frontend build under `web/dist/dashboard`.
- One protected non-secret configuration derived from `configs/pqcscan-web.evaluation.example.json` for OIDC or `configs/pqcscan-web.local-evaluation.example.json` for local evaluation.

PQCScan deliberately does not ship a credential-free synthetic identity provider or first-browser administrator. The synthetic OIDC issuer in automated tests is test code only; local organization and platform identities must be separately provisioned by installer commands. Platform and customer roles cannot be combined.

## Manual composition without the launcher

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
export PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER='set to a different tenant-free platform-health-reader credential'
```

The two control-plane bearers must be distinct. The ordinary bearer is bound to one organization administrator; the platform bearer must use an empty organization and exactly the `platform-health-reader` principal type and role. The reusable launcher creates both automatically without printing them.

Then run:

```bash
./bin/pqcscan-web run --config /absolute/private/pqcscan-web.json
```

Open `https://127.0.0.1:8443/`. The browser must trust the configured local CA. OIDC follows the configured redirect. Local users first consume their installer credential at `/auth/local/activate`, then use `/auth/login`. Both profiles return the same Secure opaque `__Host-` session/CSRF cookies and read the exact organization through the BFF and control-plane API.

## Expected behavior

- Latest repository asset detail now has a separate package-record comparison panel. The fixture-only `http://127.0.0.1:5174/assets/payments-api` shows a synthetic exact-record match for UI review; it is not pulled from PostgreSQL. A real local comparison appears only after a governed job-1.2/report-1.6 result is accepted under explicitly enabled API/profile compatibility. `LEGACY_NOT_RECORDED` and `IMPORT_NOT_APPLICABLE` are not matches. The panel cannot attest installation, runtime use or posture; it shows at most 100 items and labels truncation.

- `/` serves the built UI with no-store HTML and strict CSP.
- Hashed `/assets/*` build files use immutable cache policy.
- `/auth/*` and `/v1/dashboard/*` never fall through to static content.
- `/livez` reports process liveness; `/readyz` closes when PostgreSQL is unavailable.
- No OAuth token or control-plane bearer reaches the browser.
- Unknown, expired or revoked sessions receive a generic unauthenticated response.
- Restarting the OIDC evaluation process loses in-memory token custody and requires authentication again. Local sessions remain valid only while the PostgreSQL account, principal, credential version and session remain current; pending one-time forms fail closed across restart.

## Automated qualification

With disposable PostgreSQL DSNs loaded, `make postgres-test` includes both web lifecycles. `TestPostgresPQCScanWebLifecycle` proves real OIDC discovery, PKCE, code exchange, signed identity, PostgreSQL session creation and logout. `TestPostgresLocalPQCScanWebLifecycle` proves separate organization/platform one-use activation, role/scope rendering, worker/collector visibility, customer-portfolio denial, password login, source/account controls, Secure cookies, logout and session survival through web-process restart.

The opt-in browser completion gate additionally builds the real React bundle, completes OIDC in a configured local browser, and submits the real local login form under Chrome. It requires `Referrer-Policy: same-origin`, exact HTTPS Origin, same-origin Fetch Metadata, secure form cookie, exact field names and a `303` result while password bytes remain in a private test file:

```bash
make test-local-web-browser PQC_WEB_BROWSER_BINARY='/absolute/path/to/your/browser'
```

This local profile does not qualify production OIDC/SAML, durable token custody, delegated BFF identity, trusted proxies, public browser certificates, HA, upgrades, supported browsers or a signed matched artifact.
