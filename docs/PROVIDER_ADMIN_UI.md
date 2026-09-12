# Provider administration UI — B3D3 baseline built

Create/test/enable/rollback controls are built for the federated evaluation path (ADRs 0179/0180). ADRs 0183-0186 add LDAP candidate/test plus provider-routed login/session foundations and an audited simple-bind-only wire dependency with NTLM/MD4 removed. ADRs 0190/0191 add universal runtime-gated cutover and private candidate-bound status. The synthetic preview shows both Available and Unavailable examples but cannot mutate authentication. **Next: PQC-043C2B4C — replace evaluation browser-governance and provider-test sources with approved production contracts.**

## What is available

The separate private frontend lists external provider candidates, shows safe details, exact binding state and exact runtime availability, and provides guarded create/test/enable/rollback controls. Creation always produces an inactive DRAFT and cannot change the login route. The B3D3 baseline exposes no credential, password, token, private-key or certificate-body configuration field. Production sources and listeners remain B4 work.

The ordinary dashboard does not import this workspace or its private API paths. The private output is `web/dist/provider-admin`; the existing Go manual dashboard still serves its existing bundle. No production listener or authentication configuration is changed.

## Manual preview

Open **http://127.0.0.1:5176/** while the local preview is running. If it is stopped, run `npm run dev:admin` from `web` using the configured Node 24 environment. Select **Corporate LDAP**, enter any nonempty synthetic username/password and choose **Test LDAP connection**. The fixture changes only in memory, makes no POST request and does not contact LDAP. Use `make test-openldap-directory` for the real encrypted adapter/coordinator gate.

No login or activation credential is needed for this **synthetic preview**. It creates no accounts, issues no authorization and performs no configuration writes. Example identifiers, URLs and digests are demonstration data, not production configuration instructions.

Try selecting Corporate identity or Partner SAML broker, switching the access plane, and cycling the theme. Select **Add provider candidate** to exercise the synthetic two-step review/create flow. Use only demonstration values and a reference such as `trust:example-provider:v1`; never paste a certificate, client secret, token, password or key. The preview creates only in-memory fixture data and resets when restarted.

Select **Corporate identity** to see synthetic runtime `Available`, then **Corporate LDAP** to see `Unavailable`. Availability is display-only. The real private adapter obtains it from the authenticated status route and any actual enable/rollback independently checks deployment authority again.

## Secure data path

Default builds select the same-origin private HTTPS read adapter. It verifies the session before reading providers, requires the organization-admin role, binds every candidate to that session's organization and selected plane, refuses redirects and non-JSON responses, limits responses to 2 MiB and reads to 15 seconds, and validates closed fields, enums, bounds and chronology. Unknown mode, invalid records and unavailable services fail closed; there is no fallback to sample data.

Provider URLs are inert text. No provider metadata, sessions or draft settings enter persistent browser storage. The server remains the authority for authentication, policy and configuration digests; the browser does not compute cryptographic posture. Generated types come from `provider-admin.openapi.json`; runtime validation remains required because types do not validate network data.

## Remaining provider work

1. B4C: replace evaluation grant, session-custody, policy/approval and provider-test sources with approved production contracts.
2. B4D: package separated public-user and private-administration listeners plus approved token/intent custody.
3. B4E: qualify rollover, logout/revocation, outage, HA, load and recovery against approved live providers.

This UI preview does not qualify any production adapter or deployment.

## Developer verification

`npm run check` includes generated private-read type drift, type checks, component/client tests, public/private source boundaries and separate builds. `npm run test:admin:browser` starts its own isolated preview on port 5177 and checks desktop/mobile rendering, three-theme axe results, plane switching, inert URLs and absence of writes. For local Chrome, the test accepts a `PQC_BROWSER_EXECUTABLE` path; CI uses the existing pinned Playwright container. Neither result is comprehensive supported-browser or WCAG conformance.

See [ADR 0174](adr/0174-private-provider-administration-ui.md) and [B3D2 workflow](PROVIDER_BROWSER_WORKFLOW.md).
