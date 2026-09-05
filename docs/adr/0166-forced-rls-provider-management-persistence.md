# ADR 0166: Forced-RLS provider-management persistence

## Status

Accepted and implemented for source 0.95.0 as `PQC-043C2B3B`. Atomic provider enablement, session revocation, route switching, explicit rollback, private HTTP/UI adapters, production provider ceremonies and live-provider qualification remain unimplemented.

## Context

ADR 0165 defines one secret-free provider-management domain contract. Provider candidates, one-subject tests, optional organization-policy evidence, idempotency receipts and audit must survive process restarts without allowing a browser, automation client, compromised target or another tenant to select authority. A generic JSON settings table would weaken field, secret and compatibility controls.

Provider tests may involve an external login ceremony. Retrying a timed-out request must not repeat that ceremony if the original database transaction already committed. Partial direct SQL must not create a candidate, orphan test or policy evidence without the corresponding receipt and audit.

## Decision

Migrations 059-063 and `internal/storage/postgres/provider_management.go` implement typed, bounded tables for provider candidates, minimized tests, optional policy evidence and exact request receipts. All tables carry organization identity, force RLS and grant the application only required columns. Configuration is stored in explicit safe columns; no credential, password, token, assertion, private-key or generic-settings column exists.

Every store operation establishes tenant context and revalidates the current managed-local organization administrator, exact account and immutable subject, credential/lifecycle/revocation versions, active group membership and current group authority inside the transaction. This is the available current-administrator implementation until later external-provider principals exist.

Create, test and policy-evidence writes are serializable and advisory-locked. Receipts bind the current actor authority and exact request but exclude retry wall-clock time, so an identical later retry returns the immutable original result. A changed request conflicts. Provider-test receipt lookup occurs before the external tester seam, preventing a committed retry from repeating provider authentication.

Candidate configuration is digest-verified and immutable. The application can advance a candidate only through an exact persisted `DRAFT`/`STAGED`/`TESTED` to `TESTED` transition with a new version and matching test. Direct activation is denied until ADR 0167 defines the atomic cutover transaction. String-type and canonical-order triggers close JSON scalar coercion. Deferred constraint triggers require candidate/test/policy writes to commit with their matching receipt and safe audit. History is immutable to the application; a separately governed database administrator retains controlled cleanup authority.

Migration 059 was applied to the disposable development database before its overly large PostgreSQL regular-expression repetitions were exercised. It remains immutable. Forward migration 060 replaces those checks with compatible length-plus-HTTPS constraints; migrations 061 and 062 close controlled cleanup and transition/array rules; migration 063 adds deferred receipt/audit atomicity.

## Consequences

Provider configuration, test facts and policy references now survive restart with tenant isolation, replay and concurrency closure. No production provider is activated and no login route changes. The current adapter authorizes only active managed-local group members; external-provider administrator authority must be added with the later principal/session lifecycle, without fallback.

`PQC-043C2B3C` is next: implement one atomic enablement/cutover transaction that reloads this state, enforces organization policy, changes exactly one access-plane binding, revokes incompatible sessions and audits all-or-none. UI and automation remain `PQC-043C2B3D`.
