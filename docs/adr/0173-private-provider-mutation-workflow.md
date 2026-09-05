# ADR 0173: Private provider mutation workflow

## Status

Implemented guarded no-listener workflow for B3D2, with local TLS/PostgreSQL qualification using evaluation-only grant, custody, policy and provider-test sources. This is not production identity, a shipped listener, live-provider qualification or an administrator UI.

## Decision

The browser supplies only one strict typed create/test/enable/rollback command. The server authenticates the full session and CSRF correlation, independently checks current administrator/group/custody and organization change policy, and issues a maximum-five-minute one-use confirmation bound to the full session digest, tenant, operation and canonical command digest. One administrator is the default policy; assurance or additional approval is organization-governed, never browser-selected.

The same checks run at submission. Confirmation consumption, the shared domain operation, bounded immutable result receipt and audit commit in one serializable tenant transaction. Failure rolls back consumption as well as the operation. An exact duplicate returns the stored result only within the original confirmation lifetime and after current session/group/custody/policy checks; it does not execute again. A revoked session cannot use the browser confirmation to retrieve old transition receipts or authorize another change. This deliberately does not expose the existing raw backend self-revocation retry exception.

Current external-group/custody and policy verification is a required trusted server dependency, never a stored role check or a client-supplied proof assertion. Missing dependencies must prevent construction or deny execution. Local test adapters remain evaluation-only; production adapters and listener qualification remain B4. A provider test producer performs or retrieves a separately authenticated ceremony; the HTTP body cannot carry issuer, subject, group or assurance proof facts.

Only purpose-labelled confirmation digests, full session digests, algorithm-labelled command identity and bounded safe metadata enter PostgreSQL under forced RLS. Request bodies, cookies, CSRF values, confirmations, provider tokens and private material are not stored. Crypto uses the existing registered correlation and content-digest profiles with a distinct provider-mutation purpose. No tenant selects algorithms.

Migrations 066/067 add digest-only confirmations and bounded safe result receipts. Legacy consumed rows without receipts cannot replay. Maximum 64 pending and 4096 total retained rows per organization fail closed; production retention and distributed ingress limits remain deployment work. A private, exact-store/tenant scoped transaction context reuses the outer serializable transaction for shared domain calls; it cannot be constructed by a browser or another package and does not commit nested operations independently. Provider-test sources must be idempotent for the exact test request because a serialization retry can revisit the proof lookup.

`BrowserGovernance` validates exact current group binding/grant (maximum 30-second freshness), live custody, digest-verified schema-1.0 organization/plane policy, optional assurance/freshness and exact independent approval. There is no implicit default if the policy source fails: a source must deliberately return the single-admin baseline. A policy evidence ID in an enable body cannot bypass these checks. Production adapters for the source interfaces remain B4 and must derive grants and approvals from authenticated governance, never user claims. No test adapter is selectable from a production configuration.

Private POST routes are separate from public routes and require direct TLS/exact Host/Origin, browser session and CSRF, exact media/headers/path, bounded body/time/concurrency and closed errors. They open no listener. The later UI and separately authenticated automation must use this guarded operation boundary rather than raw storage primitives.
