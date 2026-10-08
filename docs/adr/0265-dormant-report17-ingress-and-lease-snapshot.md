# ADR 0265: Stage bounded ingress and a null-only report-1.7 lease snapshot

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C4B1 security groundwork; issuance disabled

## Context

ADR 0264 introduced a parseable but non-issuing job-1.3/lease capability.
The independent C4A review approved that dormant property and identified
three activation risks: F1, duplicate-key and resource-heavy job/lease JSON;
F2, missing independent server-side validation at a future lease write; and
F3, a future job schema becoming queueable if a guard is deleted rather than
replaced with an explicit allow-list. Durable lease storage also needs an
additive, migration-safe shape before a reviewed issuer can be considered.

## Decision

Introduce a small `internal/jsonbound` parser that rejects invalid UTF-8,
duplicate object keys at any depth, multiple values, excessive bytes,
nesting and tokens before typed/schema decoding. `execution.ParseJob`
applies it to all job versions with a 64-KiB, depth-16, 20,000-token ceiling;
the runner lease HTTP route applies a 16-KiB, depth-16, 2,000-token ceiling
before its existing unknown-field and authority checks. Those budgets are
well above the fixed-size job/lease contracts and below the general API
body limit. Errors disclose no target input. Existing 1.0–1.2 jobs retain
their meaning but ambiguous JSON now fails closed.

Migration 087 adds three nullable columns to `scan_leases` for the exact
report/context/result schema versions. A database CHECK forces **all three
to remain NULL** on every existing or new lease. No caller may persist a
report-1.7 capability in this migration; a later independently reviewed
migration must replace the constraint deliberately. Existing tenant RLS and
runtime grants remain unchanged. A local PostgreSQL test reads the absent
capability from an actual lease and proves a direct privileged UPDATE with
a non-null value fails the constraint.

At lease write, PostgreSQL constructs a server-side candidate from the
stored job, authenticated runner, exact lease ID/attempt, hybrid signer pair
and bounded server time, then calls `ValidateLeaseCapabilityForJob` before
INSERT. For old jobs, a capability is forbidden; for job 1.3, an exact typed
job/lease match is required. The current SQL selector still excludes 1.3,
and the null-only database constraint would reject its storage regardless.
`CreateJob` now names only 1.0–1.2 as queueable and explicitly rejects 1.3
and unknown future versions. Administrator creation, runner request, worker
execution and hosted report-1.7 acceptance retain their prior denials.

This is **C4B1 groundwork**, not C4B activation or production qualification.
No report, cryptographic algorithm, posture or production-action authority
changes. The migration stores no key body, credential, source path, target
content or reviewer worksheet.

## Remaining gates

C4B2 must independently review and implement operator-selected creation,
exact policy-profile/runner compatibility, durable non-null lease issuance,
lease-write binding, rollback and negative tests. It must change the
null-only constraint through a new migration rather than editing 087, and
must not weaken the strict ingress budgets or explicit queue allow-list.
An issuing job with no qualified worker/receiver would only strand work;
therefore signed producer and hosted acceptance still require C5–C12,
including hybrid evidence-digest binding, suppression/build/purpose review,
downgrade/replay/tenant/asset/commit tests and production-action separation.

## Independent review disposition

A non-author reviewer froze an **APPROVE** decision for C4B1's staged,
non-issuing property on exact PR #237 head
`9cab87e4a0098b3e9bf7356e9e2c1195e6180076` (2026-10-08). The
restricted local decision's SHA-256 is
`8e2309b07cf02f7a570567934464ce6da304be9278449ecbb9c4deebd80ea61b`;
the file remains outside Git. The reviewer inspected code statically and
did not run tests, migrations or fuzz. Required CI is a separate gate.

The review found no current bypass. It confirmed that strict admission
controls ambiguity/resources, migration 087 enforces all-NULL lease fields
even against privileged writes, and the lease-write guard and explicit
queue allow-list close the prior C4A F1–F3 concerns in this dormant state.
Before C4B2 positive issuance, the reviewer requires a new reviewed
constraint-replacement migration, strict bounded administrator issuer
ingress, server-validated durable lease round-trip, operator/profile/runner
authority, and denial/replay/concurrency/rollback tests. C5–C12 still
govern signing, acceptance, build/purpose and production-action semantics.
This approval is not activation or production qualification.
