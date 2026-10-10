# ADR 0282: Revalidate accepted hybrid evidence without action authority

Date: 2026-10-09
Status: C12B2B2A implementation; non-author review and required CI pending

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
