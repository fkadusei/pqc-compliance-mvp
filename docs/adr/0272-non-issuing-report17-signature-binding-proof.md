# ADR 0272: Prove complete report-1.7 context binding without issuance

Date: 2026-10-08
Status: accepted C6 binding contract for the non-issuing proof; activation remains open

## Context

ADR 0263 defined a strict standalone report 1.7 with bounded source context.
ADRs 0264–0269 staged a job/lease representation while preserving database,
worker and receiver denials. ADR 0271 admitted a scoped source-only restic
review, not build or production-action authority. The existing hybrid
submission signs canonical claims containing the SHA-256 digest of the entire
envelope, and hosted policy decisions carry a SHA3-384 digest of the complete
report. Until C6, no test pinned that both identities would cover every
report-1.7 context byte and reject a context-only substitution.

## Decision and proof boundary

Retain the existing algorithm-labelled hybrid profile and digest algorithms;
do not introduce a tenant-selectable algorithm or a second, context-only
digest. The candidate policy evidence digest is SHA3-384 over Go's JSON
serialization of the **entire validated report**, including the required
`source_context` object. It uses the existing hosted policy report ceiling of
8 MiB, which is tighter than report 1.7's standalone 16-MiB ceiling. No
partial, sorted-entry-only or findings-only hash is equivalent.

The candidate hybrid signing input remains the existing canonical claims:
the SHA-256 digest of the **entire result envelope** is included with the
lease, attempt, idempotency identity, signing time, ordered signer identities
and profile. The envelope includes the report and its policy decision; that
decision in turn names the complete report digest. Both ML-DSA-65 and Ed25519
must sign the same claims. A context-only edit therefore changes both the
policy evidence identity and the hybrid signing input, even if findings and
posture remain unchanged. The signing profile is authentication of a runner
assertion, not proof of a selected build, executed path or correct purpose.

For this binding contract, a site is one canonical unique lowercase
16-hex **report finding ID**. This is an identity/counting unit for the signed
context, not the independent reviewer's logical-operation unit or the six
grouped restic anchors or eleven selected JSON rows. The existing source
context rules remain first-512 bytewise-sorted eligible IDs, with suppressed
findings retained and overflow unresolved/withheld. No accuracy rate or
production-action count is derived from this choice.

`candidateReport17EvidenceDigest` is a pure, non-exported contract probe.
It validates the complete standalone report and computes the existing digest
but cannot create a policy decision, sign, issue a job or accept a result.
The C6 test signs the *candidate claims only in test code* with deterministic
test keys, verifies both components, then proves context substitution breaks
both signatures and the full-report digest. It also proves current signing,
parsing, verification and job-result paths still reject report 1.7 and a
job-1.3 downgrade. No schema, migration, policy evaluator, worker or hosted
receiver is enabled by this proof.

## Remaining gates

The exact binding contract requires non-author review before C6 acceptance;
the disposition below records that scoped review. Positive issuance still
requires a guarded
C4B2B2B2 operator/profile/runner path, compatible report-1.7 producer and
receiver, independent policy re-evaluation and the remaining C7–C12
suppression, compatibility, replay, isolation, rollback, native/non-cgo,
resource and action-contract gates. An old receiver must continue to deny
1.7; a new receiver may not use a compatibility list alone to bypass the
job/lease capability. Existing report 1.5/1.6 results remain unchanged.

This is built/local contract evidence only, not an operationally signed
report, production qualification, Go-wide scanner accuracy or permission to
discount RED.

## Independent review disposition

A non-author reviewer froze an **APPROVE WITH CONDITIONS** decision for exact
PR #244 code head `564e73599749a532bc95cc82144d86289e94512a` on
2026-10-08. The restricted decision remains outside Git; its SHA-256 is
`41397325a84d13642def3fb10de054677046e0ae450056016bcb6a0fd7cf29a3`.
The reviewer confirmed complete-report digest coverage, both hybrid
signatures' complete-envelope binding, context-only tamper failure and
continued denial by old signing/receiver/job paths. They performed static
code and hash checks, **not** test execution; CI is a separate gate. Their
prior reviews in this chain were disclosed. The approval applies to this
non-issuing contract, not hosted acceptance or scanner-wide accuracy.

Two conditions are mandatory **when** hosted report-1.7 acceptance is
activated, but require no correction to this proof:

1. The acceptance path must compute the policy evidence digest with exactly
   the proven semantics: SHA3-384 over the complete validated report under
   the 8-MiB policy ceiling. Reuse this probe or prove byte-for-byte
   equivalence for any replacement.
2. Freeze the canonical hybrid claims struct for this profile. Adding,
   removing or reordering fields requires a new versioned signature profile
   and a reviewed compatibility/migration plan, never silent reinterpretation.

The Go-struct JSON representation is deterministic within the current
signer/verifier implementation; cross-implementation canonicalization is a
separate interop review at activation. Standalone report 1.7 may admit up to
16 MiB, but reports over the 8-MiB policy ceiling cannot enter a future
policy-bound hosted result under this contract.
