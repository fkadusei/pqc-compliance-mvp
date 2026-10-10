# ADR 0281: Remove runtime mutation of accepted results and receipts

Date: 2026-10-09
Status: proposed C12B2B1 local grant hardening; independent review and CI pending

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
