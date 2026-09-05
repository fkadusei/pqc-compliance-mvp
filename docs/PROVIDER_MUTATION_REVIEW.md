# Provider mutation implementation review

Status: B3D2's guarded no-listener browser workflow is built and locally exercised with evaluation-only governance/custody/provider-test sources (ADR 0173). The original review found gaps in raw backend primitives; the browser workflow now enforces the additional boundaries below. Production source adapters and deployed listeners remain B4, and UI remains B3D3.

## Read boundary corrections

The private read handler now verifies the actual TLS connection and exact Host, rejects forwarded/identity/authorization headers, bounds paths and query strings, and rejects duplicate Origin or Fetch Metadata headers. It validates each list result's schema, tenant, access plane, ordering, uniqueness and maximum 64 count before writing a response. Detail responses must match the requested provider. These are direct-TLS controls; a trusted gateway adapter requires its own reviewed contract.

## Hardened browser boundaries and internal primitive limitations

1. Raw `provider_cutover.go` primitives check optional stored evidence but are not a sufficient transport authorization boundary. `BrowserGovernance` now loads and validates a schema/version/digest-bound organization/plane policy independently at issue and submission. Required assurance, freshness and exact independent approval cannot be bypassed by omitting a client evidence ID. MFA and second-person approval remain optional policy choices. Production policy/approval source adapters are B4; there is no implicit allow-on-source-failure behavior.
2. Managed-local authority rejects new operations after external admin cutover. Federated authority requires the exact active candidate/version/plane. The guarded workflow additionally validates the independent exact current group grant with at-most-30-second freshness and live session custody at issue and execution. Sources are mandatory and fail closed. The integration suite supplies evaluation-only sources; production directory/IdP/custody adapters remain unqualified.
3. Resolved in code: `ResolveActiveProviderRoute` uses a repeatable-read snapshot and rejects a local binding whose exact provider version differs from the current active local configuration. Errors return no partial route. Disposable PostgreSQL tests exercise baseline, external, explicit rollback and a deliberately mismatched local binding. Concurrent snapshot stress qualification remains additional evidence, not a claim made by these tests.
4. Resolved in this working tree: `parseStrict` now checks exact JSON field names, rejects duplicate keys (including escaped aliases), null values and invalid UTF-8, and bounds structural depth before typed decoding. This prevents ambiguous commands from reaching future intent issuance. No stored schema was changed.
5. Raw transition-receipt self-revocation replay is not exposed. Migrations 066/067 store full-session/command-bound confirmation identity and a bounded safe committed result. The browser retry requires current session/group/custody/policy, exact command and unexpired confirmation before returning that stored result without executing again. Revoked sessions are denied. Do not expose raw storage primitives through future automation; it must reuse equivalent guarded operations.
6. Resolved by ADR 0172: amended migration 065 backfills external rollback targets before enforcing the new constraint, drains deferred integrity checks before further DDL and preserves the exact original successful migration checksum through a pinned compatibility pair. The isolated-database regression reproduces the original failure, verifies amended upgrade/repetition, preserves historical checksum and rejects unknown history. No checksum reset, trigger disablement or customer-database downgrade is used.

## Implemented browser flow

Authenticate the current private administrator and validate CSRF. Validate one closed command and policy; issue a short-lived confirmation bound to the full session digest, tenant, action, provider and exact command content. Store only confirmation digests and safe command authority under forced RLS. Revalidate authority and policy at submission; atomically consume the confirmation with the operation's receipt/audit effects. Test expiry, wrong session/tenant/action/content, double-submit, concurrency, restart and dependency failure. External provider test callbacks remain a separate authentication ceremony and cannot be replaced by client-supplied proof facts.

## User and operations impact

Private mutation handlers and an isolated mux are built, but no listener is opened or added to the existing manual web environment. Migrations 066/067 store confirmations/receipts under forced RLS. V137 shows this boundary; earlier diagrams are historical. There is no provider administration screen yet. Deployment requires explicit reviewed production source adapters, retention, ingress controls and live qualification; test sources cannot establish those claims.

## B3D2 continuation checkpoint — 2026-09-04

The old local account can no longer list, create or roll back through the domain service after an administration-plane cutover. The rollback regression now uses the current external administrator, not a hidden local fallback. The two provider lifecycle integration tests pass uncached with the race detector against local PostgreSQL. These tests use synthetic external sessions and do not qualify current external-group/custody authority.

The later B3D2 implementation now covers those checks and handlers. Tests include all four actions through real TLS/PostgreSQL, changed group/custody/policy, changed command, exact retry, self-revoked session denial, expiry, wrong session, reconstruction, concurrent submit, rollback on failed proof, RLS and bearer absence. Next: B3D3 screens. B4 retains production source/listener/qualification work. No manual UI URL is advertised for this no-listener slice.
