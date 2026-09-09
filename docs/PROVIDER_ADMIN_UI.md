# Provider administration UI — B3D3 baseline built

Create/test/enable/rollback controls are built for the federated evaluation path (ADRs 0179/0180). ADRs 0183-0186 add LDAP candidate/test plus provider-routed login/session foundations, typed capability-gated backend cutover and an audited simple-bind-only wire dependency with NTLM/MD4 removed. The synthetic preview simulates DRAFT-to-TESTED only. Its LDAP activation control remains disabled because production sources/listeners and capability-status projection are not composed. **Next: PQC-043C2C — add Samba AD-compatible binary identifiers and bounded nested groups without claiming Microsoft AD equivalence.**

Latest checkpoint (ADR 0178): Test Provider now has a start control/client, private evaluation callback handler/coordinator and PostgreSQL completion handoff. The synthetic preview keeps Test Provider disabled; no fictional proof is generated. Existing local-web startup does not compose these components yet. The next labeled slice is **PQC-043C2B3D3 — Authenticated local composition and full-flow qualification**.

ADR 0177 now persists internal test admission and exclusive callback claims. Browser callback transport, raw-intent custody and verified completion handoff remain pending. There is still no additional manual UI test action in this checkpoint.

The next Test Provider step now has its server verification component (ADR 0176): one verified login can produce a candidate-bound proof. The browser start/callback coordinator and durable completion handoff are still pending. There is no additional manual UI action to test in this checkpoint.

## What is available

The separate private frontend now lists external provider candidates, shows safe details and exact binding state, and provides a guarded Create Candidate form. Creation always produces an inactive DRAFT and cannot change the login route. The form supports the B3D2 review/confirmation flow while exposing no credential, password, token, private-key or certificate-body field. This is part of B3D3, not its completion.

The ordinary dashboard does not import this workspace or its private API paths. The private output is `web/dist/provider-admin`; the existing Go manual dashboard still serves its existing bundle. No production listener or authentication configuration is changed.

## Manual preview

Open **http://127.0.0.1:5176/** while the local preview is running. If it is stopped, run `npm run dev:admin` from `web` using the configured Node 24 environment. Select **Corporate LDAP**, enter any nonempty synthetic username/password and choose **Test LDAP connection**. The fixture changes only in memory, makes no POST request and does not contact LDAP. Use `make test-openldap-directory` for the real encrypted adapter/coordinator gate.

No login or activation credential is needed for this **synthetic preview**. It creates no accounts, issues no authorization and performs no configuration writes. Example identifiers, URLs and digests are demonstration data, not production configuration instructions.

Try selecting Corporate identity or Partner SAML broker, switching the access plane, and cycling the theme. Select **Add provider candidate** to exercise the synthetic two-step review/create flow. Use only demonstration values and a reference such as `trust:example-provider:v1`; never paste a certificate, client secret, token, password or key. The preview creates only in-memory fixture data and resets when restarted.

## Secure data path

Default builds select the same-origin private HTTPS read adapter. It verifies the session before reading providers, requires the organization-admin role, binds every candidate to that session's organization and selected plane, refuses redirects and non-JSON responses, limits responses to 2 MiB and reads to 15 seconds, and validates closed fields, enums, bounds and chronology. Unknown mode, invalid records and unavailable services fail closed; there is no fallback to sample data.

Provider URLs are inert text. No provider metadata, sessions or draft settings enter persistent browser storage. The server remains the authority for authentication, policy and configuration digests; the browser does not compute cryptographic posture. Generated types come from `provider-admin.openapi.json`; runtime validation remains required because types do not validate network data.

## Remaining B3D3 work

1. Connect a trusted test ceremony and explicit policy-denial/approval guidance without inventing successful proof.
2. Add Enable and Rollback controls using exact binding-state versions and clear post-cutover reauthentication behavior.
3. Exercise expiry, retries, stale conflicts, cancellation and self-revoked sessions in the real private browser composition. Add matched private Go static/listener integration; do not expose admin routes through the public dashboard.

Production group/custody/policy/provider adapters and deployment qualification remain B4. This UI preview does not qualify them.

## Developer verification

`npm run check` includes generated private-read type drift, type checks, component/client tests, public/private source boundaries and separate builds. `npm run test:admin:browser` starts its own isolated preview on port 5177 and checks desktop/mobile rendering, three-theme axe results, plane switching, inert URLs and absence of writes. For local Chrome, the test accepts a `PQC_BROWSER_EXECUTABLE` path; CI uses the existing pinned Playwright container. Neither result is comprehensive supported-browser or WCAG conformance.

See [ADR 0174](adr/0174-private-provider-administration-ui.md) and [B3D2 workflow](PROVIDER_BROWSER_WORKFLOW.md).
