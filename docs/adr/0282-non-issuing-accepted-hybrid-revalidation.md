# ADR 0282: Revalidate accepted hybrid evidence without action authority

Date: 2026-10-09
Status: scoped non-author static approval for C12B2B2A; final required CI remains a delivery gate

## Staging and decision

C12B2B2 must guard job/result/receipt creation and derive action scope from
authenticated server state. ADR 0281 closed mutation, not INSERT. A callable
SQL wrapper alone cannot authenticate the caller, and revoking INSERT now
would break creation, dispatch and acceptance. This first checkpoint addresses
signed identity revalidation only. **The C12B2B2 parent is not complete.**
Creation authority separation and current actor/selection remain C12B2B2B,
before any product action-review use. No grants or migration change here.

`execution.RevalidateAcceptedHybrid` returns only nil or a fixed error,
never a report, review scope, approval, receipt issuance or action. Require
terminal COMPLETED/PARTIAL state matching the receipt, closed lease, exact
existing receipt and canonical non-future DB read time. Reuse current hybrid
acceptance to reverify both ML-DSA-65 and Ed25519 signatures, job/asset/commit/
runner/lease/key binding, complete canonical envelope/submission digests and
authoritative policy re-evaluation where applicable. Then reconstruct an
in-memory new-acceptance check at the stored acceptance time using copies
with RUNNING/active and no receipt: this checks chronology/compatibility
otherwise omitted by receipt retry. The reconstructed receipt must match.
Nothing is signed, rewritten, reaccepted or persisted.

The supplied compatibility policy is shape-checked, not authenticated.
Current list rollback denies this checkpoint while ordinary exact receipt
retry stays unchanged. This does not attest historical operator configuration.
Later key revocation does not erase historical integrity; success is NOT
current key/actor/action eligibility. The test changing `RequestedBy` to
`forged-admin` still passes: runner signatures do not authenticate the creator.
Coordinated internally consistent fabrication remains until guarded creation.

## Dormant database reader and limits

`Store.CheckAcceptedHybridResult` has no product caller. A separate read-only
REPEATABLE READ transaction sets tenant context and statement timeout, requires
`pqcscan_app`, row security and no elevated/bypass/inheritance flags, and gets
time from PostgreSQL. No borrowed browser transaction or FOR UPDATE is used.
Job JSON must match immutable indexed metadata (timestamps at PostgreSQL
microsecond precision), and stored result metadata/projections must match the
signed submission. Strict parsing and typed canonical serialization account
for JSONB key ordering without rewriting or re-signing history. Receipt time/
digests, closed lease with NULL dormant capability columns, both public keys
and registered policy content/registry and job digest pins are rechecked.
Legacy-only signatures are excluded. The reader returns no evidence bytes.

SQL filters cap persisted job text at 64 KiB, each of submission/envelope/report
at 16 MiB and policy at 1 MiB before loading. Existing parsers add independent
byte/depth/token limits. Result buffers can total 48 MiB plus job/profile and
parser/verification copies; this is not allocation/load qualification.
JSONB expansion may deny a near-limit historical object here without changing
acceptance/history. A five-second context and transaction-local five-second
statement timeout bound cooperative work, not preemptive CPU execution.
All lookup/parser/DB/context failures are one non-reflective error. Deferred
ROLLBACK ends the snapshot; no audit or lifecycle row is changed.

## Evidence and remaining gates

Unit tests cover both signatures, digests, receipt time, tenant/asset/commit,
state/lease, nil/cancelled context, policy substitution, rollback, 1.3/1.7
denial, non-mutation and the explicit creator-authentication counterexample.
Docker-local app-role tests cover success, missing/cross-tenant/elevated denial
and twelve DBA-side changes to disposable rows, each restored exactly.
The existing hosted policy worker/API/PostgreSQL test checks a policy-bound
accepted result. An AST tripwire forbids product callers; it is a review aid,
not an authorization proof. Independent review and required CI are separate.

C12B2B2B must guard direct job/result/receipt INSERT with separately trusted
issuer/receiver authority, authenticate current actor/selected policy, and
compose verification with current authorization atomically. A past read cannot
prevent revocation immediately afterward. Build attestation, real purpose
adjudication, distinct operator approval, immutable action receipt, replay/
concurrency/rollback, C4 issuance, C6 conditions, C7 rollout and C8 activation
remain mandatory. Report 1.7/job 1.3 remain non-issuing; RED counts, suppression
closure and remediation remain unchanged. This is locally exercised integrity
groundwork, not full C12B2B2 completion, production qualification or authority.

## Scoped review disposition

The frozen non-author decision approves PR #255 code head
`d4db2299fdc700fd1a26cf998cbbe803d3a24336` against
`c9014437b343b313f3a6f3aeb4492a409b5dc9f4` (23 changed files), with
no required correction. Restricted decision SHA-256:
`b4a7ee8c70e39345a094e03e36c1ffa092a3394290de4e747a1b675cec68260b`.
The decision remains outside Git. This is the same continuing non-author
reviewer, not a second human reviewer; they executed static reads only,
not tests, database, binaries or fuzz. Author execution and remote CI are
separate evidence. Final-head required CI must pass before merge.

The seven carried activation conditions are:

1. AC1: separately guard job/result/receipt creation and runtime INSERT.
2. AC2: authenticate the current actor and exact selected policy.
3. AC3: compose verification and current authorization atomically.
4. AC4: derive scope and compatibility/job/lease authority server-side,
   replacing caller-supplied shape-only inputs at composition.
5. AC5: verify deployed build and purpose, distinct operator approval,
   immutable action receipt and replay/concurrency/rollback behavior.
6. AC6: satisfy C4 issuance, C6 binding conditions, C7 rollout and C8 activation.
7. AC7: conditional resource hardening before non-cooperative storage/product
   use; the reviewer labels this non-blocking for today's dormant checkpoint.

Evidence annotations (author-verified against the pinned code, not changes
to the frozen decision): `sameCanonicalJSON` is at postgres file lines
138–142 and read-only return at 135; its 159–163/162 citations refer to the
lease helper. Contrary to informational F-C, the real hosted-policy test
directly calls the checkpoint at `internal/controlplane/policy_execution_integration_test.go:231–233`.
The fuzz run uses existing `FuzzSignedResultJSON`, not a new target. Signature
validity is checked at signed/historical acceptance time, not current read-time
key eligibility; the AST test is a review tripwire, not an authorization proof.
None of these annotations activates or changes code. The approved scope
remains dormant integrity only; C12B2B2B and the parent gate stay open.
