# ADR 0174: Separate private provider-administration UI

## Status

Accepted for B3D3. The separate list/detail workspace, exact binding-state read and guarded Create Candidate form are implemented and locally exercised. Trusted Test Provider, Enable/Rollback controls and live private composition remain unfinished.

## Decision

Build provider administration as `web/apps/provider-admin`, a separate React/TypeScript/Vite entry point and output directory. Reuse PQCScan tokens and owned UI primitives, but never import private provider routes or mutation controls into the ordinary dashboard bundle. Production remains Go-served static assets with no Node runtime.

The default data source is the same-origin private HTTPS API with opaque cookies, no-store requests, redirect refusal, bounded response reading and exact runtime validation. Resolve the authenticated session first and require the organization-administrator role before provider reads. Bind returned records to that session's organization; browser fields cannot select tenant or role. Fixture mode is an explicit build-time local-preview selection and is never a failure fallback.

Use generated OpenAPI types and a private adapter boundary. Keep issuer URLs and reference strings inert text, not navigation or executable HTML. Do not persist provider metadata, session data, confirmations or draft configuration in browser storage. Abort abandoned reads and clear stale displayed records on plane changes/errors.

Create-form request IDs use the platform Web Crypto `randomUUID()` API under the registered `secure-randomness` profile. They are non-secret idempotency identifiers, not bearer authority. Unknown/unavailable Web Crypto fails closed; no time/counter or tenant-selected fallback exists. A future source/profile replacement follows the catalog migration plan.

The screen lists and inspects candidates and loads a separate exact binding snapshot. The server returns current provider/source/version, binding version and optional previous target/expiry/eligibility after revalidating current and previous records in one repeatable-read tenant transaction. It returns no provider configuration or credential reference. The browser validates the binding against the candidate list; inconsistency closes rather than guessing from list order. Expired or invalid previous state is ineligible, while corrupt current state yields no snapshot.

Create uses generated mutation types and B3D2's exact confirm/execute endpoints. Its confirmation bearer is captured in an adapter closure, never rendered or persisted. Definite invalid/unauthorized/conflict responses destroy it; an uncertain service failure permits retry of the exact command during the server window. Success produces only DRAFT and refreshes server state. The form exposes no credential/secret body field. Public trust uses the ADR 0175 versioned reference grammar; future production custody selection must come from an authenticated tenant catalog.

The test ceremony must come from a trusted producer, never browser-supplied subject/group/assurance claims. B3D2 remains the write-security boundary. Test/enable/rollback controls and private Go listener/static composition remain B3D3 work; production source qualification remains B4.

## Validation

Require TypeScript and generated-type drift checks, component/client denial tests, public-bundle separation and existing frontend/governance gates. Synthetic preview is not authenticated live-tenant or production qualification.
