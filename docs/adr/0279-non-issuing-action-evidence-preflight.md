# ADR 0279: Stage non-issuing action-evidence preflight

Date: 2026-10-09
Status: C12B1 local contract approved by non-author static review; final CI passed and #252 merged

## Context

ADR 0278's C12A proposal preserves every built-in RED finding for review,
including test-file and suppressed findings. Report-1.7 source context
cannot prove a selected deployed binary or actual purpose. A target file,
review label, scan result or policy-looking string must not supply
organization authority. No current product path issues a report-1.7 result,
job-1.3 lease or production-action decision.

## Decision

Add a pure `internal/actionproposal.CheckNonIssuingEvidenceShape` preflight
for a future C12B workflow. It accepts a complete C12A report/proposal and
an expected tenant, asset, repository commit and full-report digest from a
future authenticated caller. Three separate interfaces resolve selected-build,
per-finding purpose and current organization-policy snapshots. The preflight
checks exact tenant/asset/commit/report binding and an exact policy
profile ID/version/digest selected by the future governed job, bounded opaque IDs,
algorithm-labelled artifact/policy digests, current UTC validity windows,
ordered one-to-one purpose coverage of every RED candidate, and a distinct
purpose reviewer versus policy selector. It rejects a proposal with withheld
RED IDs rather than treating its first 512 as a complete authority set.

The function returns only a generic success/error. It has no action,
exemption, suppression, posture, remediation, signed-result or persistence
output. Even a `TEST_ONLY` purpose classification remains a RED
`REVIEW_REQUIRED` candidate. Resolver errors never reflect source text.
An overall five-second context bounds cooperative resolvers. No network,
database, product resolver, CLI, worker, API, policy, store or dashboard
caller is added. The existing product-import tripwire still protects the
package. The internal structs are not a transmitted or stored contract;
there is no schema version change, migration or new cryptographic primitive.

## Trust and compatibility limits

This preflight checks **shape and consistency, not authenticity**. The
three resolver interfaces do not themselves prove that an artifact was
deployed, that a human reviewed purpose, or that a policy version is
currently authorized. Fake resolvers suffice for cloud-free tests but are
never production authority. An artifact digest equality check is not
artifact attestation; the 40-character Git commit is a repository identity,
not a deployment attestation. Caller-supplied scope and clock are also
unauthenticated until a concrete server-owned composition proves them.
The future concrete sources must independently prove
and reload authenticated tenant/asset/build/purpose/policy authority, then
bind an immutable receipt to exact report, proposal, actors, approvals,
policy version and chronology under tenant isolation. Replay, revocation,
expiry, concurrent review and rollback must fail closed. Source code,
filenames, scanner observations and imported data cannot implement these
resolvers. A pure success result must never be interpreted as approval.

The first preflight covers repository findings with an exact 40-character
lowercase source commit; other target types need a separately reviewed
binding. It refuses empty RED sets or truncated proposals, so it cannot
claim that absence of candidates is safe. Current report 1.7/job 1.3
issuance and hosted admission remain disabled. C12B2 must implement
authenticated sources and distinct operator decision semantics before any
production-action adjustment; C4B2B2B2, C6 activation conditions, C7
worker-drain and C8 versioned rollout remain separate. Local tests and
this contract do not establish production qualification.

## Non-author review disposition

A continuing non-author reviewer froze **APPROVE** with no required code
corrections for exact PR #252 head
`bda24dc82b9b01817a31b9cec238f108fa00fb41` against merged-main base
`2b2551f19abf7a87bd57843d5862272fe2fc8921`. The frozen restricted
decision has SHA-256
`87fe5dc835a6accf5de8136e2cd9c1abfc5ac539e24bcc13f2324d956ccaeccd`
and remains outside Git. The base-to-head diff contains exactly 17 files.
The reviewer did static source/diff inspection, not test execution, and
is the same continuing reviewer from C1–C12A, not a second human reviewer.
Required PR CI passed on that reviewed code head in run `37961594169`;
the PR fuzz job was skipped, not passed. Fresh required CI on the final
documentation follow-up also passed (run `37966128549`), and #252
squash-merged as `0422450f7bc52d603d0536e07e59808c951e67b7` without
an override.

Six activation conditions remain for C12B2: authenticated tenant-isolated
server-owned resolvers; actual deployed-artifact attestation rather than
digest equality or a build recipe; authenticated independent purpose
review; current governed policy selection; an immutable, tenant-bound
receipt with replay/revocation/expiry/concurrency/rollback closure; and
server-owned scope/clock plus bounds for non-cooperative resolvers. The
five informational notes do not grant authority. In particular, the
reviewer's zero-digest mutation test changes only the returned policy
digest and is denied by mismatch with the expected scope; the digest
parser accepts a syntactically valid all-zero value. This preflight never
claims content verification, so a concrete C12B2 resolver must prove the
actual policy identity and content independently. No report 1.7 or job 1.3
hosted path, RED discount or production-action decision is enabled.
