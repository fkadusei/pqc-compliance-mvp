# ADR 0268: Narrow runtime lease writes before report-1.7 activation

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C4B2B2A; issuance disabled

## Context

Migration 002 grants `pqcscan_app` table-wide INSERT, UPDATE and DELETE on
`scan_leases`. ADR 0267 and its independent review identified UPDATE as
a future capability-rewrite path once migration 087's all-NULL lock is
removed. The current runtime role can also name capability fields in a
direct INSERT (087 presently rejects non-NULL values) or DELETE an
existing lease; narrowing UPDATE alone would not establish a durable
issuance boundary. Today 087 denies every
non-NULL capability regardless of role, and no job-1.3 issuer exists.

## Decision

Migration 089 revokes table-wide INSERT, UPDATE and DELETE on `scan_leases`
from `pqcscan_app`, retaining SELECT. It grants INSERT on only the twelve
columns named by the current lease-creation SQL and UPDATE on only the six
columns used by current expiry, heartbeat, credential-use and completion
transitions. None of the three report-1.7 capability columns receives
INSERT or UPDATE. Ordinary INSERTs still default those fields to NULL.
The migration changes no row data, forced-RLS policy, job/lease selector,
worker, result receiver, cryptographic format, or posture logic. Migration
087's all-NULL lock and migration 088's exact tuple CHECK both remain.

A disposable PostgreSQL integration test checks effective table and column
privileges for the runtime role, confirms direct capability UPDATE and
INSERT fail SQLSTATE 42501 even when the attempted value is NULL, and
confirms direct lease DELETE is denied. In a rolled-back tenant-scoped
transaction it proves ordinary lifecycle UPDATE remains allowed; the
existing full lifecycle proves ordinary lease INSERT and subsequent
runtime transitions still work. A migration-catalog test guards the
column-scoped grant shape. No private material is stored in the test.

## Remaining authority and rollout

This is least-privilege groundwork, **not** job-1.3 or report-1.7 issuance.
Removing 087 later must not restore table-wide runtime INSERT/UPDATE.
The eventual issuer needs a separately reviewed, narrowly scoped database
write authority or a database-enforced guarded function that binds the
exact job, tenant, selected policy profile, runner, signer pair and lease
attempt in one transaction. Any privileged issuer must prove direct
runtime-role capability writes stay denied. C5–C12 still gate signed
production, hosted acceptance, disclosure and production-action semantics.
Migration 002 also leaves broad runtime writes on `scan_jobs`; activation
must prevent a direct job-1.3 row from bypassing the authenticated operator
and selected-policy creation path. Restrict that job write boundary or
enforce an equivalent database-side authorization before changing the
1.3 queue selector.

The grant list is pinned to current runtime SQL. Historical binaries that
explicitly write other lease columns may fail after migration 089; no
rolling-upgrade compatibility claim follows from current-source tests.
Before production deployment, enumerate live binary versions, drain or
qualify their lease writes, rehearse migration lock/recovery, and test
rollback without widening capability grants. A database administrator can
still modify rows; that authority needs separate operational control and
audit. This local migration is not production qualification.

## Independent review disposition

A non-author reviewer froze an **APPROVE** decision for this exact
C4B2B2A least-privilege patch at PR #240 head
`6286e7030d8afe0efcc2d38e7c4b9db85c8ec42d` (2026-10-08), with no
required corrections. The restricted local decision has SHA-256
`4c587687d5d190da9771c74a11650bd517cca3bc291ab13c55efc4ca17a7d53c`
and remains outside Git. The reviewer inspected the current lease SQL,
privilege matrix, role setup, tests and documentation statically; no
tests, migrations or database commands were executed by the reviewer.
Required PR CI is a separate current-head gate. The review confirms
current-source column coverage and privilege denial but does not qualify
historical binaries or production rollout. It specifically requires a
database-side `scan_jobs` creation boundary before any schema-1.3 queue
selector is enabled. Neither this decision nor migration 089 authorizes
C4B2B2B issuance, hosted report 1.7, production action discounts or
production qualification.
