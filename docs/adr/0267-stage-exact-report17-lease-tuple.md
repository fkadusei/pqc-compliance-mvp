# ADR 0267: Stage the exact report-1.7 lease tuple under the dormant lock

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C4B2B1; issuance disabled

## Context

Migration 087 reserves three nullable lease-version columns and forces all
three NULL. The C4B2B activation eventually needs an exact, all-or-none
report-1.7/context-1.0/policy-result-1.1 tuple. Simply dropping 087's
constraint during activation would allow partial or mismatched version
triples to be persisted even if the application validates its own writes.
Queueing job 1.3 now would also strand work: current workers and hosted
result acceptance still reject report 1.7.

## Decision

Migration 088 adds and validates a second CHECK on `scan_leases`. It permits
only (a) all three capability fields NULL or (b) all three non-NULL with
the exact fixed versions 1.7.0/1.0.0/1.1.0. Every field has an explicit
null predicate so SQL three-valued logic cannot admit a partial tuple.
Migration 087's original all-NULL constraint remains in place. Thus no
non-NULL value, including the exact future tuple, can be stored today.
The migration does not write rows, change grants or RLS, edit 087, create a
job issuer, or alter a runner/worker/result path. It stores only schema
version text and no target, credential, key or source content.

The local PostgreSQL integration test proves both constraints exist, a
direct privileged write of the exact tuple fails, and ordinary leases stay
NULL. It copies a lease into a temporary table with the real CHECKs, drops
the old all-NULL lock **only on that temporary copy**, proves the exact
tuple is structurally valid, and rejects partial and wrong-version tuples.
The entire probe transaction rolls back. A no-database migration-catalog
test guards against accidentally dropping the old lock or writing lease
rows in migration 088.

## Activation and operations

This is not C4B2B positive issuance or production qualification. A later
reviewed migration may remove 087's dormant constraint only after exact
operator/profile/runner-gated job creation, server-validated durable lease
writes, worker production, signed result compatibility and rollback tests
are ready together. Migration 088's shape check must remain; it does not
itself bind a lease to a job, policy profile, runner or signature. Those
bindings remain application and transaction obligations. C5–C12 still
govern source-role accuracy, hybrid digest binding, hosted acceptance,
disclosure and production-action semantics.

Migration 002 grants the runtime role table-level `UPDATE` on leases. Before
the dormant lock is removed, the activation review must narrow that grant
or add a database-enforced immutable capability binding so a direct runtime
UPDATE cannot replace an issued tuple outside the guarded lease transaction.
Activation must test that a direct `pqcscan_app` UPDATE of the three
capability columns fails. Column-level UPDATE grants excluding those fields
are preferred if the existing lease updates can be safely enumerated; a
database-enforced immutable binding is an alternative that needs its own
adversarial review.

`ADD CONSTRAINT ... NOT VALID` begins enforcing new writes immediately;
`VALIDATE CONSTRAINT` checks existing rows. Production deployment must
rehearse table-scan and lock duration on representative lease volume and
retain an operator rollback plan. If migration 088 is removed before any
activation, 087's all-NULL lock continues to protect issuance. No live
production database was used for this decision.

## Independent review disposition

A non-author reviewer froze an **APPROVE** decision for this exact
non-issuing C4B2B1 patch at PR #239 head
`46d5244938918d27d0be487f806fb112db80d916` (2026-10-08), with no
required corrections. The restricted local decision has SHA-256
`6084d7057a49a7ad0ced6b9d043107bd45cb7380bf409af157778b5610423475`
and remains outside Git. The reviewer reasoned about the complete NULL
lattice and inspected migration 088, its tests and docs statically; no
tests or database commands were executed by the reviewer. Required CI
passed on the reviewed code head but must pass again after this
documentation-only disposition commit. This approval does not authorize
removing migration 087's lock, C4B2B2 issuance, hosted report 1.7,
production action discounts or production qualification.
