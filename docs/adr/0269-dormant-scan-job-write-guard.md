# ADR 0269: Deny direct job-1.3 rows before activation

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C4B2B2B1; issuance disabled

## Context

Migration 002 grants `pqcscan_app` table-wide INSERT, UPDATE and DELETE on
`scan_jobs`. The independent C4B2B2A review confirmed that changing the
queue selector to admit job schema 1.3 without a database-side creation
gate would allow a direct runtime-role INSERT to bypass the authenticated
administrator and selected-policy checks. Current application code denies
1.3, but a SQL client with the runtime role does not have to call that
code. Workers and result acceptance also remain incompatible with 1.7.

## Decision

Migration 090 adds and validates a CHECK limiting stored job schema to
1.0.0, 1.1.0 or 1.2.0 and requiring the `job_json` schema marker to equal
the indexed `job_schema_version`. `COALESCE` turns a missing JSON marker
into a definite mismatch, not SQL UNKNOWN. The CHECK applies to direct
runtime and privileged INSERT/UPDATE, so no role can store a 1.3 row today
without a later reviewed migration. Existing 1.0–1.2 jobs remain valid.

The migration also revokes runtime table-wide job INSERT, UPDATE and
DELETE. Column-scoped INSERT retains only the ten fields named by the
current authenticated and automatic-dispatch creation SQL. Column-scoped
UPDATE retains only the eight lifecycle fields used by current expiry,
lease, cancellation, failure and acceptance transitions. The runtime
role cannot rewrite `job_json`, `job_schema_version`, asset, actor, tenant
or target metadata after insertion. Forced RLS and existing audit remain.
No data rows are rewritten and no code path gains 1.3 authority.

Docker-local integration proves current job creation, dispatch and
lifecycle still work; effective runtime grants exclude immutable job
UPDATE and direct DELETE; direct 1.3 INSERT under both runtime and admin
identities fails SQLSTATE 23514; missing JSON schema fails 23514; direct
runtime immutable-field UPDATE fails SQLSTATE 42501. Denial probes run in
rolled-back transactions. The migration-catalog test is a textual tripwire;
PostgreSQL integration is the runtime evidence.

## Remaining authority and rollout

This is a dormant safety boundary, **not** authenticated database issuance
of job 1.3. The runtime role can still directly INSERT an old-schema job
using its permitted ten columns, without going through the application's
asset/profile/operator checks. That pre-existing trust assumption is not
relabelled as a new authorization guarantee. Before relaxing migration
090's CHECK or adding 1.3 to the queue selector, the activation must remove
runtime direct job INSERT for that version and use a separately reviewed,
tenant-bound guarded issuer (or equivalent database-side authority), with
tests for wrong operator/profile/asset/target, direct runtime INSERT,
replay, concurrent creation and rollback. A CHECK alone cannot distinguish
an approved 1.3 job from an unapproved one.

Migration 087's all-NULL lease lock, migration 088's exact tuple shape and
migration 089's restricted runtime lease grants remain unchanged. The
worker, hybrid signature/evidence digest, hosted receiver, source-role
answer keys and production-action contract still require C5–C12 review.
Do not enable a queueable 1.3 job before those producer/receiver paths are
compatible or jobs will be stranded. After this database denial slice,
development should move to those producer/receiver gates rather than
continue adding inert database scaffolding.

Historical binaries that explicitly update currently immutable job
columns or insert other fields may fail under migration 090. Before live
deployment, enumerate/drain or qualify those binaries, rehearse the
constraint validation and grant change on representative volume, and
retain a rollback plan that does not accidentally enable 1.3. This local
work is not production qualification.

## Independent review disposition

A non-author reviewer froze an **APPROVE** decision for this exact
non-issuing C4B2B2B1 patch at PR #241 head
`9afbd06c683f965aebc2230b9bc117ba4ed39e0b` (2026-10-08), with no
required corrections. The restricted local decision has SHA-256
`7a89cd7ee1d65fa7e3acec4a7da8b69e160029d14441555654e20381612e534c`
and remains outside Git. The reviewer inspected the migration, both
creation sites, lifecycle SQL, tests and docs statically; no tests,
migrations or database commands were executed by the reviewer. CI is a
separate current-head gate. The review confirms the CHECK's missing-key
closure and current-source column coverage, but does not qualify older
binaries or eliminate direct old-schema runtime INSERT. The guarded
issuer, C5–C12, worker/receiver compatibility and a new activation
migration remain mandatory; this approval is not production qualification.
