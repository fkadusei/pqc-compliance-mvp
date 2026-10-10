# ADR 0281: Remove runtime mutation of accepted results and receipts

Date: 2026-10-09
Status: scoped non-author static approval; locally qualified grant hardening; PR #254 merged after final CI

## Context

The C12B2B plan must derive future action-review scope from a server-owned
accepted result, guarded job and selected policy. Migration 002 still
grants the shared `pqcscan_app` runtime role SELECT, INSERT, UPDATE and
DELETE on `scan_results` and `result_receipts`. Current acceptance code
inserts these rows atomically, but has no UPDATE or DELETE path for them.
Direct runtime SQL could nevertheless rewrite or remove an accepted row,
weakening the integrity of historical evidence and any later scope reader.
Forced RLS constrains tenant rows, not which columns or operations are
available within that tenant. Migrations 089 and 090 already narrowed
runtime lease and job writes; they did not change these two tables.

## Decision

Add migration 091. It revokes all runtime privileges on `scan_results`
and `result_receipts`, then grants only SELECT and INSERT to `pqcscan_app`.
The existing receiver still inserts one result and immutable receipt in
the same transaction and reads exact receipts for idempotent retry.
No stored rows are rewritten, schema is unchanged, and forced RLS remains.
The application role has no direct UPDATE, DELETE, TRUNCATE, REFERENCES or
TRIGGER authority over either accepted-result table.

The PostgreSQL integration lifecycle proves the effective current user
and exact SELECT/INSERT-only grants, including the absence of column-level
UPDATE/REFERENCES privileges. Four tenant-scoped direct mutations
(including no-op-looking UPDATEs) fail with SQLSTATE 42501, rather than a
constraint or RLS zero-row outcome, and both accepted rows remain present.
The ordinary hybrid acceptance and exact duplicate receipt retry continue
to pass. Migration-catalog assertions are a textual tripwire; the
disposable PostgreSQL run is the privilege evidence.

## Scope and remaining authority

This is a necessary integrity reduction, **not** an authenticated
accepted-result reader. The runtime role retains direct INSERT because
current acceptance needs it; a direct SQL client could attempt to
fabricate compatible job/lease/result/receipt rows. Migration 090 also
still permits direct old-schema job INSERT using its ten granted columns.
An accepted row is therefore not, by itself, proof of authorized job or
policy selection. A future guarded issuer/receiver boundary must remove
or constrain those direct INSERT paths, bind current actor and selected
policy authority, and revalidate signed result identity before any
server-owned action-review scope is trusted. No C12A/C12B1/C12B2A product
caller is added; report 1.7, job 1.3, RED discounts and remediation stay
disabled. Privileged database-owner maintenance remains an operational
trust boundary, not runtime role authority.

The grant change can break historical binaries that directly update or
delete these rows. Enumerate and drain or qualify older binaries, rehearse
upgrade/rollback and retain immutable evidence before a production
deployment. Do not edit migration 091 after release; any rollback or
future guarded write change needs a new reviewed migration. C12B2B2 owns
direct INSERT/guarded job/result provenance and server-owned scope;
separately reviewed deployed-build attestation, purpose adjudication,
independent operator decision, immutable action receipt and C4/C6/C7/C8
activation gates remain open. This local test is not production
qualification.

## Scoped review disposition

The frozen non-author decision approves PR #254 code head
`e1e1d16d05326f091d779d5149c9fca38addf9a0` against
`0ee46e95b1d22e8e9bd3f96b4287016148853fc5` (18 changed files), with no
required correction. Its restricted-file SHA-256 is
`a211e2eaf26538166b5a6231af0a5287c4b6e1e2918d7e9cb4eef7ed39b4bfde`.
The file remains outside Git. This is the same continuing non-author
reviewer, not a second human reviewer. They performed static checks only;
local execution evidence was inspected as author claims and CI excluded.
The migration's REVOKE/GRANT statements are physical lines 7–8, not the
decision's 2–3 citation; this record corrects that citation without editing
the frozen decision. Live GitHub state, not its incidental merge reference,
determines delivery status. Code-head CI run `38009232205` passed `test`,
browser and all three native-parser jobs; fuzz was skipped, not passed.
Final documentation-head CI run `38015029230` passed on
`ca078b70352daddc218f123cc02df74a6e2d4ca7`; #254 squash-merged as
`c9014437b343b313f3a6f3aeb4492a409b5dc9f4` without an override.

The six mandatory later activation conditions remain:

1. Guard or remove direct result/receipt INSERT before trusting creation.
2. Guard direct old-schema job INSERT.
3. Derive tenant/asset/commit/report/policy scope and current actor from
   server-owned accepted result, guarded job and selected policy.
4. Revalidate signatures over accepted result bytes; a row is not attestation.
5. Enumerate/drain/qualify historical binaries and rehearse upgrade/rollback.
6. Keep audited DBA maintenance a distinct operational trust boundary.

Approval does not enable report 1.7, job 1.3, exemptions, action scope or
remediation, and does not establish production qualification.
