# ADR 0286: Compose managed selection and accepted integrity in one read-only view

Date: 2026-10-10
Status: C12B2B2B2B1 built/local groundwork; review and required CI pending

## Decision and limits

The next creation ceremony cannot depend on sequential calls to ADR 0285's
current-selection reader and ADR 0282's accepted-hybrid reader: they can observe
different committed states. First stage their checks in one executable read-only
view. **This does not complete C12B2B2B2B or its parent and does not issue scope.**
One-use creation, immutable authenticated provenance, private command authority,
active organization policy/approval and an authorized writer remain separate.

`Store.CheckManagedAcceptedReview` has no product caller. Its typed internal
inputs remain untrusted org/job/asset/commit/policy/compatibility plus opaque
session/CSRF possession; no actor, clock, build, purpose or authority is supplied.
It returns only nil or the fixed `ErrManagedAcceptedReviewUnavailable`, never
an actor, report, capability, creation/action receipt, approval or write result.
No HTTP route, job/worker/receiver caller, schema, migration or grant is enabled.

## Refactor and shared view

Extract the unchanged data-validation bodies into private transaction cores:
`checkCurrentManagedSelectionSnapshot` and `checkAcceptedHybridSnapshot`.
The standalone wrappers retain their original fixed error identities and now
use private `withReadOnlyReviewSnapshot`. The composed wrapper calls that helper
once and passes the same bounded context, `*sql.Tx`, org/job and UTC instant
to both cores, current selection first. It does NOT call standalone wrappers
or open a nested transaction. No caller-supplied transaction/clock/callback API.

The helper owns one read-only REPEATABLE READ transaction, forced tenant RLS,
transaction-local five-second statement timeout and pg_catalog/public/pg_temp
search order. It requires exact non-inherited/restricted pqcscan_app session
and effective identity, valid login expiry, no creator membership or creation
INSERT; it refuses borrowed browser transactions. One materialized DB-clock
observation is reused for source expiry and both cores. Deferred rollback ends
every path; no commit, renewal, receipt or audit is made. Callback errors are
collapsed, not reflected. The common context is five seconds for the WHOLE
check, not five seconds per component.

The accepted standalone reader is intentionally hardened to the same source
profile: session_user equality, expiry/membership/creation-INSERT denial,
borrowed-context refusal and pinned search path are stricter than ADR 0282's
original wrapper. No production caller or normal acceptance/retry path changes.
The current-selection data checks and historical hybrid/signature/receipt/
policy re-evaluation bodies are preserved byte-for-byte from base `6e8e362…`.
The extracted suffix digests used for local equivalence comparison are:

- Current-selection body: `164f3b7cb25f304741942ab5a9be37d986480c19290813049b7c9c707cc50b0f`
- Accepted-hybrid body: `bcf9c0391cb98e8d0d363467a589a6606e82023e068952461f15d6c1e55e4d2d`

These are code-comparison checkpoints, not new product cryptographic profiles,
independent approval or a general proof of program equivalence.

## What is proved, and what is not

Current managed-local proof/group/account/credential/revocation and exact
job/current asset/commit/dual-policy binding now coexist with the SAME job's
accepted hybrid signatures, canonical projections/digests, receipt, closed
lease, policy evaluation and reconstructed historical chronology in one view.
Inherited job/report/profile/body bounds and closed errors remain. Policy is
REGISTERED/effective/executable, not activated/assigned organization authority.
Compatibility input is shape-checked, not authenticated operator configuration.

Snapshot consistency is NOT an authorization/commit barrier. A later committed
revocation or metadata/evidence change is invisible to the existing snapshot;
a fresh call sees it. Success cannot be cached or used in another transaction.
It still cannot authenticate original creation: ordinary creator-string job
insertion plus a matching current session can pass. Identity/metadata writers,
specialized creators and DBA authority remain trusted; old rows gain no provenance.
Historical signatures survive later key revocation under the existing integrity
contract; success is NOT current signing-key eligibility. No change to receipt
retry, suppression authority, RED counts, build/purpose or action semantics.

The accepted core may load three 16-MiB JSON projections plus copies; current
selection adds bounded job/profile/session loads. Shared timeout and field
limits are cooperative, not total heap/CPU/load/HA qualification.

## Evidence and next boundary

AST governance requires one composed snapshot call, both private cores in order,
the same context/transaction/time, no standalone/nested call and no product
consumers of the composed reader or private infrastructure. This is a review
tripwire, not proof against arbitrary reflection or future unrelated code.
Actual loopback PostgreSQL tests join real managed-local authentication/group
state with a policy-bound job, public-key registration, hybrid signing, real
atomic acceptance and ordinary exact receipt retry. Six evidence mutations,
wrong tuple/proof/tenant/reader, missing acceptance, compatibility rollback,
credential rotation, later key revocation, restored thirteen-table snapshots
and four concurrent reads exercise the boundary.

A controlled DBA update of a disposable receipt BETWEEN the two private cores
proves the first view remains coherent and a fresh composed call rejects the
new value. No sleeps or product hook are used. The exported wrapper's wiring
is separately checked structurally; the interleaving tests the shared helper/
cores, not a hidden hook in the exported method. This is local evidence only.

Next C12B2B2B2B2 must define/review the one-use private creation/selection
ceremony, immutable authenticated provenance, active policy/approval, trusted-
writer-compromise and indirect-input treatment, historical-row denial and
same authorized WRITE transaction semantics before any scope/receipt grant.
Do not reinterpret this read-only composition as AC2 activation. All ADR 0285
AC1–AC6, C4/C6/C7/C8 and later build/purpose/operator/action-receipt gates remain.
Hosted report 1.7/job 1.3, exemptions, suppression overrides and remediation
stay disabled. Earlier numbered architecture snapshots/reviewer records remain.
