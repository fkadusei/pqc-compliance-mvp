# ADR 0285: Check current managed-local job selection without issuing authority

Date: 2026-10-10
Status: C12B2B2B2A scoped non-author static APPROVE; final-head CI remains a separate merge gate

## Decision and scope

C12B2B2B2 is not one safe switch. The current job API uses evaluation bearer
principals, and the issuer still accepts a creator string. Neither can silently
become current human approval or immutable creation provenance. Stage one real,
non-issuing managed-local session/job/policy consistency checkpoint before
designing the durable creation ceremony and atomic action-scope composition.
**The C12B2B2B2 and C12B2B2B parents remain open.**

`Store.CheckCurrentManagedJobSelection` has no product caller. It takes opaque
session and CSRF proofs plus an exact job/asset/commit/policy tuple, but no actor,
group, clock, build, purpose or authority claim. Inputs are typed internal Go
values, NOT a public JSON schema. Missing proofs/invalid scope fail before SQL.
Only nil or the fixed `ErrCurrentJobSelectionUnavailable` is returned. Nothing
is created, recorded, signed, approved, renewed, audited or released.

## One read-only snapshot

Use the restricted shared app pool, a read-only REPEATABLE READ transaction,
forced tenant RLS and explicit `pg_catalog, public, pg_temp` search order.
Refuse elevated/creator-role connections, app creator memberships/INSERT grants,
and borrowed browser transactions. The DB clock is the only clock input.
Five-second cooperative context and statement timeout bound DB work; they are
not preemptive CPU/load guarantees or production qualification.

The opaque session maps to its existing purpose-labelled digest. Recheck the
stored session/CSRF, schema 1.1, active state, exact organization-admin role,
managed-local provider/custody, AAL1 baseline, chronology/deadlines and maximum
15-minute authentication age. Validate canonical stored session times; the
existing validator uses second-resolution time, while freshness/job/profile
chronology comparisons retain the DB clock's precision. No session refresh.
Reload the active local administrator group and membership, matching account/
subject, current credential and principal-revocation versions. An external
administration binding denies managed-local selection; no external fallback.
Account password/verifier material is not selected by product code. Stored role
text alone cannot grant group membership.

Bound role JSON to 1 KiB and relevant session strings before loading. Job JSON
is capped at 64 KiB and goes through the existing strict `execution.ParseJob`;
indexed creator/schema text is separately bounded before allocation.
Require indexed fields to match, an uncancelled current 1.1/1.2 job, repository
commit, exact policy reference and actual session subject matching RequestedBy.
Reload the current asset/owner snapshot; changed metadata denies this check.
This initial scope is the current creator's own job, not delegated approval,
automatic dispatch authorization or a general administrator action workflow.

The profile is bounded to 1 MiB, REGISTERED, organization-issued, available
before job request, effective at request/read time and executable/compatible
with the job/report/ruleset. Recompute both identities from the complete profile:
the existing job reference uses SHA-256; the explicitly supplied registry digest
uses SHA3-384. Both are fixed registered profiles, not caller-selected algorithms
or fallback. A matching digest field without matching content is insufficient.
Registration/compatibility is not organization-policy activation/assignment.

## Meaning and residual trust

Success proves consistency and proof possession in this snapshot, not an
immutable event, fresh deliberate approval or who originally created the job.
The test deliberately calls ordinary CreateJob without session proof and then
passes the current check: matching RequestedBy cannot authenticate creation.
Historical pre-092 rows gain no provenance. The accepted-hybrid signature/receipt
checkpoint stays separate; calling these two methods sequentially is NOT atomic
composition and can never create action authority.

Session/account/group state and its issuer remain trusted server governance.
The app retains existing identity/metadata writes; a compromise able to fabricate
those records is not defeated by this check. Specialized creator credentials and
DBA authority remain trusted. Current asset comparison detects changes but does
not authenticate a maliciously fabricated matching historical job/asset pair.
Read-only snapshot success is not a guarantee after return or against concurrent
revocation in a later transaction. No capability/receipt is returned for reuse.

## Local evidence and mandatory next gates

Unit tests cover fixed errors, missing proof before SQL, digest/identifier shape,
CSRF/freshness boundaries and session-role/provider/custody substitution.
The actual loopback PostgreSQL fixture uses existing managed-local password
authentication and activated group state. Wrong tenant/proof/reader, seven
tuple substitutions, twenty-two disposable DBA-side state mutations, restored
snapshots and four concurrent read-only checks exercise the boundary. Fixture
values remain internal; no password/session/verifier output or files. Makefile
runs the new lifecycle uncached. This is local evidence, not independent testing.

Next C12B2B2B2B must define/review a guarded creation/selection ceremony with
immutable authenticated provenance, one-use exact command binding and private
transport authority, current organization policy/approval, indirect-input and
trusted-writer-compromise treatment, historical-row denial, and same-transaction
current authorization plus accepted-signature/receipt revalidation. Prove stale/
revoked/replayed/substituted/concurrent/rollback denials before any action scope.
Do not wire this helper as an approval shortcut. External identity/delegation,
deployed-build/purpose attestation, distinct operator decision and action receipt
remain further gates. Report 1.7/job 1.3, RED discounts, suppression overrides
and remediation stay disabled. Migrations 087–092 and current writers are unchanged.

Production requires the retained ADR 0283 AC1–AC6 rollout/custody evidence and
C6/C7/C8 activation controls; local success and a draft review do not close them.

## Scoped non-author review and retained activation conditions

The frozen 2026-10-10 continuing non-author static decision approves PR #257
head `2d9765b381fb7cbabd99407852dc57bf2a4de539` against
`5543956a72d985ca7d48dda52eb131fb6bea7f2c` (21 files, 894 insertions):
**APPROVE**, no required code correction. Restricted decision SHA-256:
`88c3707b944f428349b62f32c8e511c6d1494ad1e934663e67fe35e65a961953`.
The frozen file stays unchanged and outside Git. The reviewer attests no patch
authorship or prior author-answer access. This is the same continuous reviewer,
not a second human reviewer. Only static checks were executed; no build, tests,
database or binary was run by the reviewer. Author-recorded local evidence is
inspected claims. Remote CI is a separate final-head gate.

| Condition | Mandatory before activation/action-scope authority |
| --- | --- |
| AC1 | Guarded creation/selection ceremony, immutable authenticated provenance, one-use exact command and private transport authority. |
| AC2 | Same authorized transaction for current authority and accepted-hybrid/signature/receipt revalidation; sequential calls are not composition. |
| AC3 | Active organization policy/approval and distinct operator decision; registration/effectiveness is not assignment. |
| AC4 | Trusted identity/metadata writer compromise, indirect-input influence and historical-row denial. |
| AC5 | External identity/delegation, deployed-build/purpose attestation, distinct operator decision and action receipt. |
| AC6 | C4 issuance, C6 binding conditions, C7 sequencing and C8 versioned activation. |

All six remain open. Scoped approval closes none of the C12B2B2B2 parents or
production/action gates. The five informational notes retain time precision,
unique-principal schema assumptions, credential/revocation mapping, snapshot
coverage (not sequences/TOAST), and the fixed freshness profile as review duties.

### Author annotations against the exact pinned source

These clarify the record without editing or claiming a reviewer amendment:

- This reader pins search_path in its transaction, not through a new app-pool
  factory. Creation-pool pinning in ADR 0283 is a different boundary. Actual
  BeginTx/clock/digest sites are current_job_selection.go:58/:69/:155, not the
  frozen locators or registry_policy.go. Scope tuples remain caller supplied
  and checked, not a fully server-derived authenticated action scope.
- SQL bounds precede client loading/parsing, not every possible database-side
  allocation. Cooperative limits remain unqualified for CPU/load assurance.
- NOT EXISTS checks the external binding visible in this snapshot, not a later
  concurrent commit. The external-provider mutation tests the session-provider
  denial; it is not a live concurrent administration-cutover test.
- The forged-creator mutation changes both column and JSON to the same value.
  It fails against the authenticated session subject, not a column/JSON mismatch.
  The 1.1 job has two positive checks; the 1.2 job has one, not an npm retry.
- The disclosed first fixture used SHA3-384 registry identity where SHA-256 job
  identity was required; the legend correction was V150, not V149. Historical
  npm-advisory material is not validation of this slice. No current fuzz claim
  or independently executed local run is added by the review.
