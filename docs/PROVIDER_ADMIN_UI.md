# Provider administration UI — B4C5 bounded operations built

Create/test/enable/rollback controls are built for the federated evaluation path (ADRs 0179/0180). ADRs 0183-0186 add LDAP candidate/test plus provider-routed login/session foundations and an audited simple-bind-only wire dependency with NTLM/MD4 removed. ADRs 0190-0198 add runtime-gated cutover, private status, production source separation, guarded provider policy lifecycle, exact production provider tests, operator retention, distributed authenticated rate authority, deployment deadlines and pinned Chromium/Firefox/WebKit evidence. The synthetic preview shows Available/Unavailable and in-memory policy examples. **Next: PQC-043C2B4D — package separated private/public listeners and approved external session/intent custody.**

## What is available

The separate private frontend lists external provider candidates, shows safe details, exact binding/runtime state and provides guarded create/test/enable/rollback controls. It also shows the current administration/user provider-change policy and supports immutable impact proposal, exact optional second-admin approval, apply and older-tenant baseline initialization through the private API. Creation always produces an inactive DRAFT and cannot change the login route. No credential, password, token, private-key or certificate-body configuration field is exposed. Production external/test sources and listeners remain B4 work.

The ordinary dashboard does not import this workspace or its private API paths. The private output is `web/dist/provider-admin`; the existing Go manual dashboard still serves its existing bundle. No production listener or authentication configuration is changed.

## Manual preview

Open **http://127.0.0.1:5176/** while the local preview is running. If it is stopped, run `npm run dev:admin` from `web` using the configured Node 24 environment. Select **Corporate LDAP**, enter any nonempty synthetic username/password and choose **Test LDAP connection**. The fixture changes only in memory, makes no POST request and does not contact LDAP. Use `make test-openldap-directory` for the real encrypted adapter/coordinator gate.

No login or activation credential is needed for this **synthetic preview**. It creates no accounts, issues no authorization and performs no configuration writes. Example identifiers, URLs and digests are demonstration data, not production configuration instructions.

Try selecting Corporate identity or Partner SAML broker, switching the access plane, and cycling the theme. Under **Authentication change policy**, choose **Edit policy**, change the maximum age and select **Review policy change**. The preview can activate or withdraw the proposal and shows non-actionable records in collapsed history. **Reset to baseline** fills baseline values but still requires normal review and activation. There is deliberately no delete action. Select **Add provider candidate** to exercise the synthetic two-step review/create flow. Use only demonstration values and a reference such as `trust:example-provider:v1`; never paste a certificate, client secret or private material.

Select **Corporate identity** to see synthetic runtime `Available`, then **Corporate LDAP** to see `Unavailable`. Availability is display-only. The real private adapter obtains it from the authenticated status route and any actual enable/rollback independently checks deployment authority again.

## Secure data path

Default builds select the same-origin private HTTPS read adapter. It verifies the session before reading providers, requires the organization-admin role, binds every candidate to that session's organization and selected plane, refuses redirects and non-JSON responses, limits responses to 2 MiB and reads to 15 seconds, and validates closed fields, enums, bounds and chronology. Unknown mode, invalid records and unavailable services fail closed; there is no fallback to sample data.

Provider URLs are inert text. No provider metadata, sessions, confirmations, approval or draft settings enter persistent browser storage. The server remains the authority for tenant, actor, current policy, policy/command digests and apply; the browser does not compute cryptographic posture. Generated types come from `provider-admin.openapi.json`, `provider-mutations.openapi.json` and `provider-policy.openapi.json`; runtime validation remains required because types do not validate network data.

## Remaining provider work

1. B4D: package separated public-user and private-administration listeners plus approved token/intent custody and require the production operation wrapper.
2. B4E: qualify native browsers, rollover, logout/revocation, outage, HA, load and recovery against approved live providers.
3. B4F: retire quarantined legacy provider references through the approved secret-safe runbook.

This UI preview does not qualify any production adapter or deployment.

## Developer verification

`npm run check` includes all three generated private contracts, type checks, component/client tests, public/private source boundaries and separate builds. `npm run test:admin:browser` starts its own isolated preview on port 5177 and checks desktop/mobile rendering, policy display, three-theme axe results, plane switching, inert URLs and absence of network writes. `make test-frontend-browser-local` runs both dashboard and provider-admin suites in the pinned network-isolated Playwright container with separate writable dependency/cache volumes. Neither result is comprehensive supported-browser or WCAG conformance.

See [ADR 0174](adr/0174-private-provider-administration-ui.md) and [B3D2 workflow](PROVIDER_BROWSER_WORKFLOW.md).
