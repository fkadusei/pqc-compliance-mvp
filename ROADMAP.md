# Roadmap

**Phase closeout (2026-10-10 / ADR 0287):** source-context/action-authority
groundwork ends at merged #258 (`b4e64eda…`, final CI `38060480452` passed).
Closeout is not production activation; unfinished C12B and hosted-1.7/job-1.3,
build/purpose/operator/action-receipt and rollout gates are deferred/incomplete.
Preserve safeguards and restricted evidence; no automatic nested continuation.

**Accepted fixed milestone: RESTIC-SCANNER-1.** Repaired four fixed source API families
(scrypt, Poly1305, SHA-256, OpenPGP) against the unchanged pinned restic selection.
Deliver a repeatable local native/non-cgo JSON/HTML acceptance workflow,
before/after site and coverage comparison, bounded fuzz/regression evidence,
one final non-author review and normal CI delivery. Status: complete fixed
implementation and final non-author APPROVE, code-head CI passed; final
documentation publication CI/merge-gated (ADR 0288). All 23 ledger sites match;
36 baseline sites are preserved, with 59 findings and unchanged coverage/RED/GRAY.
[Fixed scope, exclusions and ten finish criteria](docs/RESTIC_SCANNER_MILESTONE.md).
No child slices; other TODOs are not silently added. Stop at this milestone's
acceptance; ask before expanding scope or restarting deferred authorization.
No replacement development milestone is authorized or queued by this closeout.

Checkpoint descriptions below are historical evidence, not execution order.

**Closed-phase: PQC-052B2G6C3-C12B2B2B2B1 / ADR 0286.** Current managed-local
selection and accepted hybrid integrity share one restricted read-only view and
DB instant. Data-validation cores are unchanged; no product caller, write,
scope/receipt or approval. Interleaving evidence proves consistent views, not
authority after return or original provenance. The parent remains open; B2
must provide the one-use private ceremony and immutable authenticated creation
before authorized write composition. Scoped continuing non-author static
APPROVE covers #258 code head `72e33be7…`; ADR 0286 retains all six activation
conditions and reproducible suffix conventions. Final-head CI passed and #258
merged; production remains separate, no second human review is claimed.
[ADR 0286](docs/adr/0286-non-issuing-atomic-managed-review-snapshot.md).

**Previous: PQC-052B2G6C3-C12B2B2B2A / ADR 0285.** A real managed-local
session/CSRF and current job/asset/policy check runs in one read-only snapshot,
with DB time and complete SHA-256/SHA3-384 profile recomputation. No product
caller, receipt, approval or action; a creator string still does not prove
original creation. This is only the first checkpoint of the open B2B2B2 parent.
Next B2B2B2B stages the guarded immutable creation ceremony and atomic
authorization/signature/receipt composition. Scoped continuing non-author static
APPROVE covers PR #257 code head `2d9765b3…`, no required code correction;
ADR 0285 retains all six activation conditions. Final-head CI/merge and
production remain separate. [ADR 0285](docs/adr/0285-non-issuing-current-managed-job-selection.md).

**Previous: PQC-052B2G6C3-C12B2B2B1 / ADR 0283.** Current writes now use
separate issuer/receiver principals; migration 092 denies shared-app INSERT
on jobs/results/receipts, including column grants. Local normal workflows and
denials pass. New API sources are mandatory, with no app/admin fallback.
Role credentials remain trusted; indirect metadata, historical provenance and
current human/selected-policy authority remain B2B2B2. The parent remains open;
no action, 1.7/1.3 or production qualification. Scoped continuing non-author
static approval covers exact PR #256 code head `ad365cf2…`, with no required
code correction. ADR 0283 retains AC1–AC6; production rollout/custody and
B2B2B2 authority remain open. Final-head CI/merge remain separate gates.
[ADR 0283](docs/adr/0283-role-separated-current-creation.md).

**Previous: PQC-052B2G6C3-C12B2B2A / ADR 0282.** A dormant accepted-hybrid
reader rechecks one read-only tenant snapshot, both signatures, policy,
receipt digests and historical chronology. It issues no scope or decision.
This is the first C12B2B2 checkpoint, NOT full guarded creation: direct
INSERT and current actor/selection remain C12B2B2B. Scoped non-author static
approval covers exact PR #255 code head `d4db2299…`; all seven activation
conditions remain; final CI passed and #255 merged as `20106c5…`.
Report 1.7/job 1.3 stay disabled.
[ADR 0282](docs/adr/0282-non-issuing-accepted-hybrid-revalidation.md).

**Previous: PQC-052B2G6C3-C12B2B1 / ADR 0281.** Migration 091 limits the
runtime role to SELECT and INSERT on accepted results and receipts.
Direct UPDATE/DELETE now fails by privilege while normal acceptance,
dashboard reads and exact receipt replay continue. Docker-local PostgreSQL
tests pass. Direct INSERT and old-schema job INSERT still need a guarded
issuer/receiver boundary before stored rows can authenticate review scope.
Scoped non-author static review approves PR #254 code head `e1e1d16…`;
final-head CI run `38015029230` passed and #254 merged as `c901443…`.
All six activation conditions remain; no production qualification follows.
[ADR 0281](docs/adr/0281-accepted-result-runtime-write-restriction.md).

**Previous: PQC-052B2G6C3-C12B2A / ADR 0280.** A dormant registry-policy
resolver now rechecks the complete registered organization profile: exact
tenant/issuer/ID/version/digest, actual profile bytes and effective
window. Cloud-free tests and a disposable PostgreSQL forced-RLS read pass.
The selection actor is synthetic, not authenticated; no production-action
decision, RED discount, report-1.7 acceptance or job-1.3 issuance is
enabled. A continuing non-author static review approved exact PR #253
code head `e9f2fcd…` with no required correction; required CI passed on
the final head and #253 merged. C12B2B must derive selection
and scope from server-owned authority; deployed-build/purpose proof and
immutable receipts remain.
[ADR 0280](docs/adr/0280-non-issuing-registered-action-policy-recheck.md).

**Previous: PQC-052B2G6C3-C12B1 / ADR 0279.** An uncalled, non-issuing
evidence-shape preflight checks that future selected-build, per-finding
purpose and organization-policy snapshots consistently bind one tenant,
asset, repository commit and complete RED proposal. It refuses stale,
substituted, incomplete or withheld evidence, but it does not authenticate
the sources or issue an action decision. C12B2 must bring concrete
authenticated sources, immutable receipt, distinct operator approval and
independent review. A continuing non-author static decision approved
exact PR #252 code head `bda24dc…` with no required code correction;
final required CI passed and #252 merged. Hosted report 1.7 and job 1.3
remain disabled.
[ADR 0279](docs/adr/0279-non-issuing-action-evidence-preflight.md).

**Previous: PQC-052B2G6C3-C12A / ADR 0278.** A separate, non-issuing
action-review contract binds the complete standalone report 1.7 and lists
only IDs of validated RED findings as `REVIEW_REQUIRED`. The pinned restic
sample retains seven classical-RED review candidates, including three in
test files; no filename, suppression or missing build/purpose fact grants
an exemption. There is no product caller, signed issuance, hosted admission,
posture change or production-action authority. Local tests/fuzz pass, and a
continuing non-author static review approved exact PR #251 head `2995775…`
with a separately frozen correction addendum; required CI passed on the
final head and #251 merged. C12B needs separately
governed build/purpose/policy evidence before an operative decision.
[ADR 0278](docs/adr/0278-non-issuing-action-review-proposal.md).

**Previous: PQC-052B2G6C3-C11 / ADR 0277.** The existing signed-result fuzz
target joins the weekly/manual 16-target campaign and local `make fuzz`.
The unchanged 20-minute cap retains 630 seconds of headroom over 570 seconds
of requested fuzz time. Exact-command governance, two-worker bound, canary
non-reflection and signed-result byte/depth/token boundary tests pass locally.
A continuing non-author static reviewer approved exact PR #249 head
`c3de66e…`; no second human reviewer participated. Required CI passed and
#249 merged. Manual run `37886072897` on exact merged-main `3cfb107…`
completed all sixteen fuzz targets and the full workflow SUCCESS under the
cap. This is one bounded campaign, not production qualification. Report
1.7 stays closed; C12's separate deterministic action contract is next.
[ADR 0277](docs/adr/0277-admit-signed-result-fuzz-with-bounded-campaign.md).

**Previous: PQC-052B2G6C3-C10 / ADR 0276.** A required two-build gate now
exercises the pinned public CLI, scanner-quality, receive-first context,
report and signed-result tests in native and non-cgo modes. The same 18
canonical restic test-source IDs and four safe coverage identities are pinned;
negative and disclosure tests run in both modes. A frozen non-author static
decision approved exact PR #248 head `342e881…` without required
corrections; required CI passed and #248 merged. This is locally observed
parity, not a Go-wide accuracy or production claim. Report 1.7 stays
non-issuing; C11 fuzz/resource upkeep follows.
[ADR 0276](docs/adr/0276-pin-report17-source-context-parser-parity.md).

**Previous: PQC-052B2G6C3-C9 / ADR 0275.** Current signed-result parsers now
reject ambiguous duplicate keys and over-budget JSON before independent
schema and typed decoding. Cloud-free adversarial tests and a Docker-local
hosted lifecycle prove current-path substitution, exact-retry and rollback
boundaries. A frozen non-author decision and correction addendum approve the
exact C9 code head; required PR CI passed and #247 merged. Activated report 1.7 remains closed; its
future live-path and concurrency qualification is separate.
[ADR 0275](docs/adr/0275-bounded-signed-result-adversarial-admission.md).

**Previous: PQC-052B2G6C3-C8 / ADR 0274.** The API now fails before listening
on ambiguous or unsupported result/report/runner compatibility lists.
Report 1.7 cannot be enabled by configuration; report 1.6 remains the
explicit governed opt-in. Removing a version blocks new acceptance, while
exact historical receipt retries remain idempotent. A non-author static
decision approved the exact current-profile preflight with no required
corrections; a later versioned 1.7 activation transition remains open. C9
adversarial tests are next; C7 worker-drain qualification and
C4B2B2B2/C10–C12 are separate.
[ADR 0274](docs/adr/0274-non-issuing-compatibility-preflight.md).

**Previous: PQC-052B2G6C3-C7 / ADR 0273.** A target-owned repository file
formerly changed active RED to GRAY by supplying unauthenticated exception
text. New default CLI, selected local-policy and worker scans ignore that
file; hosted result admission denies ungoverned suppression claims.
Historical reports are unchanged. A non-author static review approved the
code with mandatory worker-first/drain and ordered rollback conditions.
The current worker version is not distinct from the old one, so a runner
version pin cannot yet separate them; operational rollout remains blocked
pending a new release and exact-profile rehearsal. C8 compatibility is the
next development slice; C4B2B2B2/C9–C12 remain separate.
[ADR 0273](docs/adr/0273-close-target-owned-suppression-authority.md).

**Previous: PQC-052B2G6C3-C6 / ADR 0272.** A non-issuing contract proof binds
the complete validated report-1.7 context into the existing policy evidence
digest and hybrid signing claims. Test-only signatures demonstrate tamper
failure; operational signing and hosted acceptance still reject 1.7.
Non-author static review approved the exact code head with two activation-time
conditions: preserve the proven full-report digest semantics at hosted
acceptance and version/migrate any canonical-claims change. Required CI is
a separate gate. C7 suppression-authority review is next, before any
coordinated job/lease activation or production-action change.
[ADR 0272](docs/adr/0272-non-issuing-report17-signature-binding-proof.md).

**Previous: PQC-052B2G6C3-C5B / ADR 0271.** A frozen prior-exposed restic
worksheet and separate non-author comparison agree on six grouped
pre-scan anchors and the existing 36 true-positive observations, while
preserving known source/context gaps and different counting units.
Build scripts provide recipe evidence, not proof of a deployed binary;
report-1.7 build/purpose stays UNVERIFIED with no action authority. Next
is C6 exact hybrid signature and evidence-digest binding, then guarded
activation only after worker/receiver compatibility and C7–C12 review.
[ADR 0271](docs/adr/0271-restic-c5b-context-adjudication.md).

**Previous: PQC-052B2G6C3-C5A / ADR 0270.** A source-only, private restic
packet binds all 544 admitted public files and asks generic
role/build/purpose questions without showing author answers or scanner
observations. Prior reviewer exposure was disclosed; report-1.7
build/purpose remains UNVERIFIED and no signed producer or hosted
acceptance is enabled. The separate C5B decision is above.
[ADR 0270](docs/adr/0270-source-only-c5-review-packet.md).

**Previous: PQC-052B2G6C3-C4B2B2B1 / ADR 0269.** Migration 090 denies
stored job 1.3 rows and mismatched/missing JSON schema markers, while
runtime job writes are restricted to current creation and lifecycle
columns. Docker-local direct-SQL and existing job/dispatch flows pass.
No report-1.7 job can be queued, executed or accepted. Next is C5
independent source/build/purpose evidence, then C6 hybrid binding and
worker/receiver compatibility before any coordinated C4B2B2B2 activation.
[ADR 0269](docs/adr/0269-dormant-scan-job-write-guard.md).

**Previous: PQC-052B2G6C3-C4B2B2A / ADR 0268.** Migration 089 removes
`pqcscan_app` table-wide lease writes and grants only current creation and
lifecycle columns. The three report-1.7 capability columns remain
unwritable by the runtime role; direct SQL denial and ordinary lease flows
pass Docker-local tests. The all-NULL lock remains, so no 1.3 issuer or
hosted result is enabled. C4B2B2B2 needs a distinct capability-writing
authority, closure of the broad runtime job-write path, compatible
workers/receiver, activation/rollback and historical binary upgrade
qualification; C5–C12 remain.
[ADR 0268](docs/adr/0268-narrow-runtime-lease-write-grants.md).

**Previous: PQC-052B2G6C3-C4B2B1 / ADR 0267.** Migration 088 stages the
exact all-or-none report-1.7 lease-version tuple while migration 087's
all-NULL lock remains. A Docker-local test confirms even the exact tuple
cannot be durably written today and checks future shape only on a
rolled-back temporary copy. No job 1.3 issuer, worker, hosted result or
posture change is enabled. C4B2B2B needs a coordinated, separately reviewed
activation migration plus operator/profile/runner and worker/receiver
readiness; C5–C12 remain. [ADR 0267](docs/adr/0267-stage-exact-report17-lease-tuple.md).

**Previous: PQC-052B2G6C3-C4B2A / ADR 0266.** Administrator create-job JSON
now uses duplicate-aware byte/depth/token limits before asset lookup or
creation. Valid 1.1/1.2 jobs remain; malformed and unknown capability input
fails closed. This is ingress hardening only: no 1.3 issuer, compatible
worker, report-1.7 acceptance or production-action change. C4B2B2 requires
separately reviewed positive issuance with worker/receiver readiness;
C5–C12 remain gates. [ADR 0266](docs/adr/0266-bounded-administrator-job-ingress.md).

**Previous: PQC-052B2G6C3-C4B1 / ADR 0265.** Job and runner-lease JSON now
have duplicate-aware byte/depth/token limits; PostgreSQL uses an explicit
queueable-schema allow-list and validates the job/lease capability before
INSERT. Migration 087 reserves a durable lease snapshot but forces every new
capability column NULL. No report-1.7 job can be queued, leased, executed or
accepted. A non-author static review approved this non-issuing state on
exact PR #237 commit `9cab87e…`; required CI is separate. C4B2 requires a
new reviewed activation migration, exact
operator/profile/runner governance and adversarial rollback tests; C5–C12
still gate signed results and hosted acceptance.
[ADR 0265](docs/adr/0265-dormant-report17-ingress-and-lease-snapshot.md).

**Previous: PQC-052B2G6C3-C4A / ADR 0264.** Job schema 1.3 now strictly
describes report-1.7 source-context capability, with an exact optional typed
lease counterpart. This is dormant: administrator creation, PostgreSQL
queueing, runner lease requests, worker execution and hosted acceptance all
remain closed. Independent static review approved this non-issuing state on
exact PR #236 commit `d679d77…`; CI and activation remain separate. Next is
separately reviewed durable issuance under explicit
operator, policy-profile and runner authority; C5–C12 still prevent signed
result activation. No report, posture or action-count change follows.
[ADR 0264](docs/adr/0264-dormant-report17-job-lease-capability.md).

**Previous: PQC-052B2G6C3 / ADR 0263.** Standalone report 1.7 now has a
strict receive-first source-context format: only bounded finding IDs tied
to exact Go test-file source evidence, while build selection and purpose
remain unverified. Existing report versions reject the field; current
workers and hosted result envelopes still cannot issue or accept 1.7.
The pinned restic scan remains 36 findings, 18 proposed test-file IDs,
classical RED seven and PQC GRAY. A non-author review now conditionally
approves the receive-first boundary; C1–C3 canonical/suppression/negative
tests are independently confirmed on PR #234. C4–C12 still gate governed
job/signature acceptance and any later production-action logic. Reviewed
scrypt, Poly1305, SHA-256 and OpenPGP gaps follow. A later manual merged-main
[CI run 37677458047](https://github.com/fkadusei/pqc-compliance-mvp/actions/runs/37677458047)
passed all fifteen fuzz targets, including report 1.7, and the full workflow;
this is bounded validation, not independent review or production qualification.
[ADR 0263](docs/adr/0263-receiver-first-finding-source-context.md).

**Previous checkpoint: fuzz reliability / ADR 0262.** The existing weekly/manual fuzz
campaign previously hit its ten-minute limit before the final target. A
twenty-minute cap, a source-role JSON target and bounded duplicate-aware
validation make the campaign testable without changing signed evidence or
posture. Manually dispatched main-branch CI run `37633768760` now passes all
fourteen fuzz targets and the full workflow; this is bounded validation, not
production qualification. The next product slice remains a separately
versioned signed source/build-context contract and independently reviewed
production-action semantics; reviewed crypto-detection misses follow.
[ADR 0262](docs/adr/0262-bounded-fuzz-campaign-reliability.md).

**Previous checkpoint: PQC-052B2G6C2 / ADR 0261.** Local `--source-roles` now emits a
private, opt-in Go test-file evidence companion and HTML labels. The pinned
restic sample has 18 `GO_TEST_SOURCE` and 18 unresolved findings; all 36
detections, seven classical-RED calls and PQC GRAY remain unchanged. This
does not identify deployed code or alter production actions. Next is a
separately versioned signed finding-context contract, build/purpose evidence
and independently reviewed deterministic action-count policy. Then address
reviewed scrypt, Poly1305, SHA-256 and OpenPGP misses in bounded slices.
[ADR 0261](docs/adr/0261-opt-in-local-go-source-role-preview.md).

**Previous checkpoint: PQC-052B2G6C2 / ADR 0260.** `pqcscan scan --coverage-paths`
now produces an opt-in, private local `coverage-paths.json` companion with
bounded root-relative skipped/ignored names, closed reasons and a withheld
count. The pinned restic scan identifies `LICENSE`, two READMEs and `go.mod`
while preserving 36 findings, 544/540/4/3 coverage and unchanged posture.
The main signed JSON/report 1.5/1.6, SQLite, hosted workers and tenant APIs
carry no new path field; this local file can disclose repository structure
and is not production-qualified hosted evidence. Next is versioned source-
role/purpose versus production action handling, then the reviewed missing
cryptographic operations. [ADR 0260](docs/adr/0260-opt-in-local-coverage-path-detail.md).

**Previous: PQC-052B2G6C2 / ADR 0259.** The exact 544-file licensed restic
v0.19.0 source selection is now a network-free test fixture with per-file
identity, marker-first admission and separate selected-source versus observed
checkpoints. Native and non-cgo real-engine tests repeat the reviewed 36
current findings, 544/540/4/3 coverage, PQC GRAY and classical RED without
running restic or touching its backup fixtures. The test preserves, rather
than fixes, the scrypt/Poly1305/SHA-256/OpenPGP gaps and test-only MD5
action-count question. The reviewer addendum's workflow physical-line
citations still need a separate correction; no workflow line-level oracle
is published. Source-role/purpose and hosted path disclosure remain separate,
followed by missing operations in bounded slices. No Go-wide or production
qualification follows. [ADR 0259](docs/adr/0259-restic-application-source-regression.md).

**Previous validation decision: PQC-052B2G6C2.** Independent source-first
review of restic v0.19.0 confirms all 36 reported Go call locations in each
mode, while scrypt, Poly1305, eight SHA-256 sites and OpenPGP verification
are unrepresented. Three of seven MD5-driven classical RED calls are in tests;
four production uses are cloud-protocol hashes. Keep detection, purpose,
source role and production action separate. Before admitting an offline
application regression, resolve an acquisition mistake: 536 Go files plus
four root files is 540, not 541; three CI YAMLs and a nested README raised
the actual scanner input to 544 files, outside the original reviewer's stated
scope. A separately frozen addendum finds no direct crypto in those workflows,
one delegated external provenance-signing flow and exact counter agreement;
the earlier decisions remain untouched. Next bind safe offline source/coverage
evidence, retain OpenPGP as an in-cell gap, decide TLS configuration scope,
and select bounded detector repairs. No scanner
behavior, Go-wide threshold or production qualification changes here.

**Previous: PQC-052C9G.** Exact Go `crypto/cipher.NewCTR` calls now produce
source-only CTR findings. Only an immediately following same-local
`XORKeyStream` in the same lexical block changes that one finding from
construction to transform-source; nested branches do not prove execution.
The pinned securecookie tree now has eight findings in both builds, including
two reviewed CTR regions, but remains GRAY. Block algorithm, IV provenance,
direction, authentication and runtime remain unknown. C9H MAC interface
computation remains queued behind the application review and source-role/
coverage truth work.
[ADR 0258](docs/adr/0258-bounded-go-ctr-stream-source-context.md).


**Previous: PQC-052C9F.** A source-first independent review of the complete,
BSD-licensed `gorilla/securecookie` v1.1.2 tree exposed direct Go crypto/rand-read
and constant-time-comparison gaps. Exact `crypto/rand`/`crypto/subtle` AST
admission now adds those two runtime sites to four prior HMAC/AES findings in
both builds, while one unsupported file keeps GRAY. Source arguments remain
opaque; no entropy, runtime or security-strength approval follows. Next C9G
addresses CTR stream context, then C9H MAC interface computation. Fresh
representative applications and per-cell thresholds remain B2G6C2 work.
[ADR 0257](docs/adr/0257-bounded-go-rng-and-subtle-source-evidence.md).


**Previous: PQC-052B2G6C1 Stage 2 reconciliation.** A non-author source-first
review found a direct SHA-256 artifact hash in the 2.1.5 release workflow,
making the original empty whole-tree oracle incomplete. That original stays
frozen; a separate author-corrected oracle records the supply-chain integrity
site and was subsequently confirmed by the reviewer. The 3.0.4 empty whole-tree row is
approved for that pinned tree only. Scanner observations remain zero
findings/GRAY, with one known workflow-site gap under whole-tree scope; bounded
failed-file identities are now retained in the test checkpoint. Next B2G6C2
needs fresh positive whole-application review, plus separately prioritized
workflow and requirements-manifest coverage. No broad accuracy threshold.


**Previous: PQC-052B2G6C1 initial checkpoint.** Two complete, licensed MarkupSafe release trees
are pinned as an untuned public negative/version holdout. Both modes produce
zero findings/GRAY, but 21/16 files are unsupported and non-cgo additionally
fails one/two ordinary Python files with a bounded-analysis error. The earlier/later setup versus
pyproject/lock forms show build metadata variation without proving installed
or runtime behavior. This is one correlated library family and no independent
approval. Next B2G6C2 needs a non-author reviewer, fresh positive applications
and representative customer evidence before per-cell thresholds. [ADR 0256](docs/adr/0256-versioned-public-no-crypto-holdout.md).

**Previous: PQC-052B2G6B.** Native and fallback Python source paths now mask
inert quoted text before rule matching. The measured false RSA/RED from a
migration note becomes zero findings/GRAY in both modes; real RSA requests
and literal sizes remain. Native f-string expression calls are retained, while
malformed or call-shaped lexical fallback input fails inspection coverage.
This is a bounded source repair, not an approved Python accuracy rate.
[ADR 0255](docs/adr/0255-python-inert-string-source-closure.md).

**Previous: PQC-052B2G6A.** Eight two-file no-crypto applications now test all
eight current language profiles in native and fallback modes. Seven emit no
findings; one Python quoted RSA note historically yielded a false RED before
B2G6B corrected it. A generated blind 221-file,
sixteen-site source manifest prepares non-author review without including
scanner output or claiming approval. Actual independent, version/build-varied
application adjudication and fresh holdouts remain B2G6C gates before any
per-cell threshold.

**Previous: PQC-052C9E.** Direct-header C/C++ OpenSSL RSA calls now separate
empty allocation, context and key-size configuration from key-generation
source requests. Fresh fixtures and the pinned POCO selection pass in both
parser modes; five fallback exception-message false positives are removed
through exact source review. Requested bits and source branches do not prove
actual keys, active builds or runtime behavior. B2G6 remains the independent
representative-evidence gate before broader language claims.
[ADR 0254](docs/adr/0254-bounded-openssl-rsa-source-context.md).

**Previous: PQC-052C9D.** Bounded JavaScript/TypeScript WebCrypto source requests
for HMAC and RSA-OAEP are built with opaque arguments and per-call identity.
Generation/import stay separate from source operations; actual key properties,
provider choice and runtime behavior remain unknown. The fresh fixtures match
both parser modes without granting ecosystem qualification. C9E subsequently
addresses OpenSSL construction/context; B2G6 independently adjudicates representative
evidence. [ADR 0253](docs/adr/0253-bounded-webcrypto-source-evidence.md).

**Previous: PQC-052C9C.** Bounded JavaScript JWT ownership, source requests,
streaming factories and closed selectors now expose three pinned JWS sites in
both parser modes. Algorithm declarations no longer substitute for operations;
unknown selectors and key strength remain unknown. The subsequent C9D WebCrypto
work uses fresh fixtures; C9E and independent B2G6 evidence remain open.
[ADR 0252](docs/adr/0252-bounded-javascript-jwt-source-evidence.md).

**Previous: PQC-052C9B.** Java generic `MessageDigest` and
`SecretKeyFactory` requests now preserve weak SHA/MD5/DES/TDEA decisions and
bounded SHA aliases without claiming successful hashing, derivation, provider
behavior, or key strength. Five missing Spring Security sites are now represented
in native and non-cgo modes; full Java qualification remains open. Next C9C:
third-party JWT ownership and operations. [ADR 0251](docs/adr/0251-java-kdf-hash-factory-evidence.md).

**Previous: PQC-052C9A.** Four standard Go RSA signature functions are inventoried
with opaque arguments, independent identity, operation-aware policy and pruning
conservation. JWT-Go has four newly represented source sites; full Go qualification
remains open. [ADR 0250](docs/adr/0250-go-rsa-signature-source-evidence.md).

**Previous: PQC-052C8C4C.** Bounded nullable/private-readonly source receivers,
conditional uncertainty and semantic-budget coverage closure are built/local.
Wider .NET
properties/DI/cross-file/build/overload/qualification work remains parent C8C4.
[ADR 0249](docs/adr/0249-bounded-csharp-receiver-context.md).

**Previous: PQC-052C8C4B.** Same-file using/global-alias scope and strict pruned
HMAC factory metadata are built/local. Next C8C4C measures selected nullable/local
and field receiver context; cross-file project binding, implicit imports, DI,
overloads and independent qualification remain open. [ADR 0248](docs/adr/0248-bounded-csharp-using-scope.md).

**Previous: PQC-052C8C4A.** Bounded .csproj framework declarations are inventory
context only, not source-to-project binding or build/runtime approval. Parent
C8C4 remains open. Next C8C4B tackles bounded global-using/type context without
restoring or executing projects; wider fields/DI/cross-file/overloads and C9/B2G6
independent qualification remain separate. [ADR 0247](docs/adr/0247-declared-dotnet-framework-context.md).

**Latest: PQC-052C8C3.** Selected static MAC/hash and SHA-3 families now retain
safe declared digest and source/candidate roles without key/tag/runtime assurance.
Per-call and metadata conservation preserve weak failures and source observations.
Next C8C4 adds wider framework/build/context; C9/B2G6 retain broader qualification.
[ADR 0246](docs/adr/0246-csharp-static-mac-and-sha3-inventory.md).

**Previous: PQC-052C8C2.** Selected .NET construction and generation requests
remain separate from actual source operations and key strength. Policy/report/
dashboard consumers preserve that distinction; same-line and metadata-only tests
retain independent context. No new runtime authority or schema. Next: C8C3 static
MAC/SHA-3; C8C4 wider context and requested-configuration UI/API basis.
See [ADR 0245](docs/adr/0245-csharp-construction-and-request-semantics.md).

**Previous: PQC-052C8C1.** Direct framework/ASP.NET PBKDF2 is inventoried without
password/salt/output data. Safe literal counts/digests drive deterministic
failure/review/unknown decisions; same-line calls keep separate parameters.
Four ASP.NET sites are now visible with unknown context in both modes (12→16
findings); all nine Otp.NET sites remain. Next: C8C2 construction semantics,
C8C3 static MAC/SHA-3, C8C4 framework/context, then C9/B2G6 broader qualification.
See [ADR 0244](docs/adr/0244-csharp-direct-pbkdf2-inventory.md).

**Previous: PQC-052C8B.** The unchanged nine-site .NET oracle now matches in both
modes through hash/RNG inventory, without runtime/entropy/key-strength claims.
Prior broad observations remain; reserved ASP.NET gains six RNG observations.
Next C8C broadens .NET factory/static-operation and framework/parameter evidence,
then C9A–E and B2G6 address other language gaps and independent/negative breadth.
See [ADR 0243](docs/adr/0243-csharp-hash-rng-inventory.md).

**Latest scanner repair (PQC-052C8A):** HMAC construction is no longer a claimed
computation; a missing typed-local ComputeHash is now inventoried, and unresolved
receivers remain LOW/UNKNOWN candidates. Unchanged Otp.NET has four of nine
authored APIs represented, with five hash/RNG sites still open. Both modes conserve
the prior eight-project observations. Next: C8B neutral hash/RNG, C8C broader .NET
context, C9A–E cross-language gaps and B2G6 reviewed/negative application breadth.
See [ADR 0242](docs/adr/0242-csharp-hmac-inventory-and-operation-boundaries.md).

**Current scanner campaign (PQC-052B2G5):** broad discovery and reviewed accuracy
proceed together across eight additional pinned public source selections (221
source files plus licenses). Offline native/fallback output exposes concrete
.NET/Go/Java/JWT/WebCrypto/OpenSSL gaps without ecosystem accuracy claims. Next:
C8A certainty repair, C8B/C9A–E repairs, B2G6 negative/application breadth and
independent adjudication. This supersedes serial one-small-repository-at-a-time
testing. See [campaign](docs/SCANNER_CAMPAIGN.md).

**Latest scanner edge (2026-10-02):** PQC-052B2G4 / ADR 0240 measures a complete unchanged 16-file Otp.NET snapshot with MIT/per-file and Base32 CC BY-SA notices. Both modes find three HMAC constructors versus nine desired direct API observations, leaving six unrepresented and constructor/operation semantics incorrect. No key sizes/strength or runtime proof; unsupported .sln keeps overall/PQC/standards GRAY, classical YELLOW. Matrix 1.14.0 adds evidence only; runtime/rules/policy/schemas are unchanged. Next `PQC-052C8A` fixes C# factory context and bounded HMAC receivers; C8B hash/RNG, Java C7C, independent review/thresholds, dependency advisories and production qualification remain open.

**Historical 2026-09-29 scanner D2A checkpoint:** ADR 0226 hardens direct package.json parsing against duplicate/case-confusing keys, unsafe references, ambiguous recognized scopes, wrong types and resource overflow. Failed files lower coverage without emitting partial CBOM claims. Matrix 1.7.0 changes no measured accuracy answer. D2B's local preview followed; range/workspace/alias semantics and installed-state qualification remain later.

**2026-09-28 scoped positive-evidence checkpoint:** ADR 0225 adds a local, read-only report review for exact negotiated hybrid TLS key establishment, independent certificate/authentication status and collector-versus-semantic coverage. It never grants whole-asset approval or alters signed report/PQC status. Next active scanner slice is `PQC-052D2` direct-manifest reconciliation/provenance. `PQC-026A2` signed hosted positive evidence and qualified affirmative readiness remain separately open.

**2026-09-26 signed hosted policy checkpoint:** ADR 0223 locally qualifies new-job policy evaluation and independent signed-result acceptance. Next is a minimized authorized history/dashboard projection of accepted decisions, while preserving legacy/no-decision labels. Positive quantum readiness obligations and full policy lifecycle are later gates; this does not make organizational policy management or production rollout complete.

**2026-09-27 policy checkpoint:** ADRs 0222–0224 locally qualify lease-bound policy retrieval, hybrid-signed hosted evaluation with independent receiver recomputation, and minimized authorized dashboard/history projection. Historical native and imported evidence remain explicitly non-evaluated; policy PASS never means PQC GREEN. Next: reviewed positive quantum obligations and requirement coverage. Production qualification, policy lifecycle/composition, certificate requirements and OPA remain separate gates.

PQC-026A1 now provides bounded local requirement previews. Next is PQC-026A2 governed selected-profile/evidence binding; positive quantum evidence obligations, certificate requirements and full policy lifecycle remain unfinished.

**Immediate priority:** PQC-026A0 assessment correctness and report repair precedes further scanner expansion. PQC-026A1 supplies reviewed positive obligations/exact-profile execution and dashboard combined/legacy projection; do not equate this conservative repair with complete policy qualification.

## Active sequence — 2026-09-22

C3 merged in PR #184 after CI. D1 adds bounded npm recorded-version inventory. Next is **PQC-052D2** direct-manifest privacy/strictness, reconciliation and provenance; links/workspaces/other formats/build configuration and B2 qualification remain open.

C3's controlled scanner-to-React acceptance passed locally. Complete the branch's remote CI/review/merge checkpoint before starting **PQC-052D** dependency/build/configuration work. B2 independent qualification and wider dataflow remain open.

Latest: C2B completes the explicitly bounded native local-wrapper capability. Next is **PQC-052C3**, a reviewed CI checkpoint and scanner-to-dashboard acceptance demonstration. Wider dataflow, non-cgo parity and B2 independent qualification remain separate work, not hidden inside a completed checkbox.

Latest: C2A resolves the native direct-import alias miss and prevents public-exponent key-size inference. Next is **PQC-052C2B**, bounded Python parameter/wrapper and qualified-call typed facts. Fallback gaps, broader B2 and independent qualification remain open.

Latest: C1B fixes the last measured Go false attribution through conservative constructor evidence. Next is **PQC-052C2**, Python alias and bounded parameter fixes. Do not infer block/mode linkage or completed Go ecosystem support; B2 breadth/review remains open.

Latest: PQC-052C1A removes two Go attribution false positives. Next is **PQC-052C1B**, conservative AES constructor/mode attribution, followed by measured Python fixes. B2 breadth/review/thresholds remain open; earlier checkpoints below are historical.

Latest: PQC-052B2D adds three synthetic multi-file repository scenarios. Next is **PQC-052C1**, fixing reproduced Go attribution defects using the existing evidence. Broader B2 corpus, independent review and approved thresholds remain unfinished alongside this work; they need not block correcting known defects. Earlier checkpoints below remain historical.

PQC-052B2C resolves the two metadata questions and adds seven certificate/TLS integration scenarios. The 39-case corpus remains bounded; independent review, representative repositories, broader transport metrics and resource/scale acceptance remain open. Existing semantic detector fixes remain PQC-052C.

PQC-052B2B adds six manifest cases and separate declaration scoring (39 total). Next B2 work must adjudicate metadata semantics, broaden repositories/certificates/TLS and obtain independent review before approving thresholds. Existing detection fixes remain PQC-052C.

PQC-052B2A adds the first two licensed version-pinned public examples (33 cases total), with source-kind labels and retained license/provenance. B2 remains open for representative repositories, evidence breadth, independent review and acceptance thresholds. Existing detection defects are unchanged.

PQC-052B1 now provides [31-case synthetic measurements](docs/SCANNER_QUALITY.md), distinct native/fallback checkpoints and an explicit defect queue. Next is PQC-052B2 corpus breadth/independent review/thresholds, then measured PQC-052C fixes. B remains incomplete; no production accuracy claim follows from regression stability.

PQC-052A now supplies the embedded capability catalog, CLI and generated [support matrix](docs/SCANNER_SUPPORT_MATRIX.md); Python uses portable module-backed cgo parsing (ADR 0207). PQC-052B is next. Existing lower roadmap entries are historical checkpoints, not current capability claims.

ADR 0206 consolidates the agreed boundaries. After scanner A/B provides trustworthy evidence, the first policy milestone is PQC-026A exact-profile execution, followed by PQC-030 preview and PQC-026B lifecycle UI/API; composition, exceptions and distribution remain PQC-027–031. See [policy design](docs/CRYPTOGRAPHIC_POLICY_DESIGN.md). This does not resume B4E or claim any new policy runtime.

Scanner-first priority: `PQC-052A` support matrix → `PQC-052B` measured ground-truth corpus → `PQC-052C` targeted fixes and actual scan-to-dashboard demonstration. `PQC-043C2B4E` is paused; its implementation and production-qualification gaps remain open. This sequence supersedes the historical next/current statements below. See [Scanner and asset coverage plan](docs/SCANNER_COVERAGE_PLAN.md) for proposed language expansion, early mainframe exports, asset inventory (`PQC-056`), metadata-only store approval proposals and qualification boundaries. This update changes planning only.

## Platform checkpoint and historical roadmap

`PQC-043C2B4A-C5` provide runtime admission/status, source separation, guarded provider policy/test/operations and browser evidence. D1-D3 add separated direct-TLS listeners plus scoped intent/session custody; D4A adds concrete Vault Transit/KV material protection; D4B supervises readiness; D4C locally qualifies the joined direct runtime with real TLS/PostgreSQL and synthetic external providers. D4D now adds plane-disjoint mTLS gateway authority and a matched non-root Go-BFF/React image release contract with SBOM/provenance/Cosign verification. Next: B4E executes live provider/deployment qualification. No protected-tag signed web artifact, live gateway/Vault/IdP profile or production provider is qualified.

PQC-043C2C now has the directory contract, OpenLDAP adapter, candidate administration/test and provider-routed LDAP login/session foundations for separate user/private-admin planes. ADR 0186 removes NTLM/MD4 from the simple-bind-only internal wire subset; ADR 0189 locally qualifies exact binary GUID/SID, account-state and bounded direct/nested `tokenGroups` behavior against a pinned Samba AD-compatible fixture. AD login remains disabled because simple bind supplies no channel-binding evidence. Next are B4 production sources/listeners/status for currently built providers; Windows Server AD DS and approved customer directories remain separate qualification.

`PQC-052` is now a P0 scanner-foundation track. The eight current language targets remain bounded-pattern implementations until a versioned ecosystem support matrix, measured ground-truth corpus, deeper semantics/configuration evidence, enterprise-scale security gates and independently approved representative-repository evidence are complete. Broad language expansion follows the same admission template; it cannot substitute quantity for trustworthy coverage.

`PQC-053` is now the P0 governed cryptographic knowledge-graph track. It extends the existing 30-type asset graph with deterministic temporal observations for code, cryptographic uses, algorithms, opaque keys, public certificates/stores, services, owners, evidence and exact policy decisions. PostgreSQL remains authoritative; bounded human and future agent context APIs expose citations/uncertainty without direct graph access, private material, model-provider lock-in, AI-authored authority or AI posture. Contract work can begin independently, while trustworthy scan-derived graph claims depend on `PQC-052A/B`.

ADR 0188 approves **CipherPosture** as the future brand, **Enterprise Cryptographic Posture Management** as its category, `cipherposture-platform` as the target repository and `cipherposture` as the target CLI. `PQC-055` is a P0 compatibility/trust migration, not a current rename. Existing PQCScan, `pqc-compliance-mvp`, signed-release identities, artifacts, schemas and work-item IDs remain authoritative until exact release/admission/cloud trust, module, executable, configuration/session, deployment/identity, documentation and multi-profile qualification gates pass.

Baseline provider administration UI is built and locally qualified (ADR 0180). **Current: PQC-043C2C — LDAP and Active Directory provider implementation.** Separate private automation (B3D4), production federation/custody/listeners (B4), and broader browser/rapid-operation UX (PQC-049B) remain open.

B3D3's combined private UI/OIDC/PostgreSQL flow is locally qualified and has a disposable manual lab (ADR 0179). **Next: PQC-043C2B3D3 — Enable and Rollback UI controls.** Live database failover, customer IdPs, SAML/browser breadth and production custody remain separate qualification work.

Current B3D3 edge: Test Provider UI/start/callback and atomic completion components are built (ADR 0178). Next: **PQC-043C2B3D3 — Authenticated local composition and full-flow qualification**, joining real OIDC, PostgreSQL and the private browser. Enable/Rollback follows that qualification.

Provider testing now includes PostgreSQL admission and exclusive claim (ADR 0177). Next is the private callback/intent-custody coordinator and verified completion handoff, followed by UI controls. Continue updating the maintained production architecture page; keep numbered snapshots unchanged.

B3D3 Test Provider has single-subject verification (ADR 0176). Private start/callback coordination and verified completion handoff remain ahead of the UI and Enable/Rollback. Only numbered architecture snapshots are paused by user direction.

B3D3 now has private list/detail, exact binding state and guarded Create Candidate review/confirmation. Next: trusted Test Provider ceremony integration, then Enable/Rollback and real private composition. Migration 068 quarantines legacy non-reference values; production qualification requires secret-safe retirement/re-registration and constraint validation.

Provider-administration checkpoint: B3D2's guarded no-listener mutation workflow is built and locally tested. Next is B3D3's accessible provider administration UI over [the private contract](docs/PROVIDER_BROWSER_WORKFLOW.md). B3D4 retains separate workload automation; B4 retains production group/custody/policy/test sources, released private listeners, retention/rate controls and live qualification. Local test adapters are not production completion.

## M0 — foundation (this repository)

- Go CLI and stable scanner interface
- Embedded, versioned CryptoDB rules
- Repository pattern scanner and synthetic fixtures
- Normalized findings, CBOM, JSON/HTML output
- Deterministic RED/YELLOW/GREEN/GRAY evaluation
- Certificate and TLS plugin scaffolding
- Independent PQC, classical-security, standards-profile, and coverage decisions (current baseline complete)
- Versioned charter/status/traceability, repository-local governance and validation skills, synchronized architecture snapshots, and CI drift checks (complete)

## M0.2 — portfolio hardening (complete)

- Python, JavaScript, Java, C, .NET, Go, and TLS-configuration rule expansion
- Coverage-aware readiness and report schema 1.1.0
- Marker-only private-key findings with JSON/HTML canary verification
- Five-repository acceptance harness
- Rule provenance and HTML coverage presentation

## M1 — trustworthy repository inventory

- Detector adapter and Python lexical classification (complete in v0.3)
- Tree-sitter Python syntax filtering with portable lexical fallback (complete in v0.4)
- Python alias facts and canonical-root/symlink enforcement (complete in v0.5)
- Tree-sitter call facts, ownership metadata, and bounded/binary-safe scans (complete in v0.6)
- Enforced report schema, fuzz canaries, and Go AST facts (complete in v0.7)
- CI fuzz budgets, allocation regression instrumentation, and opaque key-container handling (complete in v0.8)
- Portable Java and JavaScript semantic adapters with comment filtering, alias normalization, and multiline calls (complete in v0.9); native Tree-sitter grammars remain
- Cross-language comment-only false-positive suppression for C-family and common configuration formats (complete in v0.9.1)
- Deterministic finding deduplication with semantic evidence preference and grouped locations (complete in v0.10)
- Governed, expiring, auditable repository suppressions with private-key exclusions (complete in v0.11)
- Public PEM X.509 inventory with private-key parser exclusion and safety tests (complete in v0.12; bounded streaming and automatic DER rejection hardened in v0.17)
- Explicit TLS endpoint inventory with SNI, chain metadata, pinned DNS, exact allowlisting, and SSRF controls (complete in v0.13)
- TLS multi-address retry and asset-aware incomplete-scan reporting (complete in v0.13.1)
- Negotiated TLS key-exchange posture, chain roles, assessment conclusions, and governed asset metadata (complete in v0.14)
- Accessible offline HTML light/dark theme selection (complete in v0.14.1)
- Optional local SQLite history with immutable snapshots and retention controls (complete in v0.15)
- Deterministic same-asset scan comparison and baseline deltas (complete in v0.16)
- Direct cryptographic-library manifest inventory across seven ecosystems (complete in v0.17)
- Decision-trust hardening for private artifacts, certificate ingestion, coverage, history reads, and comparisons (complete in v0.17)
- Native Java, JavaScript/JSX, and TypeScript/TSX Tree-sitter adapters with context-aware crypto-call filtering, alias/type normalization, bounded redacted facts, and portable fallback (complete in v0.18)
- Product non-drift principles, portable enterprise deployment architecture, and strict tenant-neutral scan job/result envelopes (v0.19 foundation; API boundary wired in v0.24, CLI remains local)
- Native C/C++ OpenSSL and C#/.NET semantic adapters with reviewed call families, safe local aliases/constants, bounded redaction, and portable fallback (complete in v0.20)
- **PQC-052 production-quality ecosystem hardening (planned P0):** qualify the current eight language targets through an explicit machine-readable support matrix, per-cell ground truth and quality thresholds, bounded wrapper/dataflow/build/configuration coverage, enterprise-scale/adversarial tests and approved real-repository evidence before comprehensive support claims or broad language expansion.
- **PQC-053 governed cryptographic knowledge graph (planned P0):** add strict entity/edge catalogs, deterministic evidence projection, temporal forced-RLS PostgreSQL observations, safe resolution, bounded context APIs, human impact views and read-only citation-bearing agent context. Existing domain records remain authoritative and any later graph database is a rebuildable read-only index.
- **PQC-055 CipherPosture naming migration (planned P0):** complete clearance and a controlled old-verification/new-issuance transition for repository/workflow trust before changing GitHub; then migrate module, executable, configuration/session, OCI/Kubernetes/SPIFFE and UI/documentation identities with bounded compatibility, conflict denial and independently verified releases. No global replacement or wildcard trust.
- Dependency/manifest and crypto-library inventory (direct declarations complete in v0.17; lockfiles/transitives remain)
- Suppression file with owner, reason, and expiry
- SARIF output, automated schema validation, semantic coverage metrics, golden report tests
- Entropy-aware evidence redaction, symlink/root enforcement, and fuzz tests

## M2 — public-key infrastructure

- Opt-in bounded PEM public-certificate parsing with key/signature metadata (complete in v0.12; automatic DER rejected since v0.17)
- Explicit TLS endpoint input, bounded timeouts, SNI, chain and negotiated-parameter inventory (complete in v0.13)
- Network allowlist and SSRF defenses (complete in v0.13)
- Signed CryptoDB releases and policy profiles

## M3 — team MVP

- SQLite persistence and scan history (complete in v0.15)
- Diff/baseline workflows (comparison complete in v0.16; CI exit policy remains)
- Reusable repository/TLS scan engine behind CLI adapters (complete in v0.21; execution-envelope worker adapter remains)
- Signed, lease-bound result submission and replay/idempotency acceptance contract (complete in v0.22; transactionally persisted in v0.23)
- Hybrid PQC result-submission contract (`ML-DSA-65+Ed25519-v1`) with all-of cryptographic tests, algorithm-bound multi-key registration/revocation, exact-pair leases, API upload, receipts, downgrade rejection, and atomic PostgreSQL acceptance (current unreleased slice complete; supervised evaluation worker complete; production lifecycle/adapters remain)
- Single-tenant-first, organization-scoped PostgreSQL control plane with leased asynchronous jobs (storage complete in v0.23; authenticated admin/runner HTTP foundation and live lifecycle complete in v0.24; production identity/observability remains)
- Managed, outbound connector, and CI execution using the same report and result envelope (shared orchestration, supervised execution, governed acquisition, exact broker authority, durable retry, lease lifecycle, quotas, strict probes, portable TLS 1.3 runner/broker mTLS, provider-neutral lifecycle/custody contracts and cloud signing adapters are complete. Protected v0.41.0/chart 0.5.1 pin and locally qualify the exact worker/broker pair with same-image runtime init, no-remount public enrollment/CRL reload, rollback closure and recovery. Container expansion is paused; managed custody/egress and production platforms remain separate qualification tracks.)
- ADR 0101 runtime/trust source foundation is built: same-owner private runtime leaves and an optional generation/freshness/tenant/runner/CRL-bound public bundle projector. ADR 0102 deliberately keeps the initial matching chart at two images by using strict Kubernetes atomic public mounts; raw ConfigMap enrollment does not claim projector-equivalent generation rollback protection. Managed custody/IAM/egress, production sandbox/storage/CNI, OpenShift, authenticated observability and independent production approval remain separate qualification work.
- Permanent cloud-free and Docker-PostgreSQL local test profiles using production contracts (complete); keyless signed multi-architecture worker OCI release contract with SBOM/provenance and the independently verified `v0.25.0` development release complete; fail-closed Cosign v3 bundle admission plus positive/negative private-GHCR local qualification and Helm render/contract gates complete, with production controller/air-gap and live Kubernetes/OpenShift qualification later
- Continuous discovery: strict authenticated ingress, governed scheduling/dispatch/recovery, separate controller/collector/broker workloads, strict CSI packaging, exact enrollment projection, three-role signed release/admission, authenticated webhook governance, and imported-key AWS KMS App custody are built. The exact private fixture passes from governed observation through immutable job, worker lease, KMS-backed token, 86 tree/144 blob reads, immediate revocation, 140-file scan, YELLOW/350 findings, source cleanup, hybrid evaluation signing, durable outbox and PostgreSQL receipt. Worker migration 024 and collector migration 025 provide separate secret-free append-only lifecycles, pre-revocation fingerprint authorization, broker-owned cleanup, cross-lease/run quarantine and expiry release. Both exact evaluation reruns pass. ADR 0095 keeps secret-free expiry quarantine as the only built/default profile and reserves encrypted recovery behind separate implementation and qualification gates. Managed result signing, restricted egress, released-image Kubernetes/OpenShift HA, authenticated telemetry, rotation/reimport, outage/recovery and production approval remain.
- Vault KV v2 webhook custody and governance: the certificate-authenticated exact-version resolver, strict API configuration, authenticated expected-version activation/emergency revocation, forced-RLS migration 023, immutable secret-free audit/status, schema-3.0.0 route separation, historical rollback denial, and cross-replica runtime HMAC path are built and locally tested without static Vault tokens or fallback. Live approved Vault/GitHub qualification remains.
- Production qualification governance: the master execution sequence, restricted evidence template, stop/requalification rules, and live runbooks for Vault, GitHub, Kubernetes/OpenShift, PostgreSQL HA, workload PKI/external CAs, OIDC/SAML, and air-gapped deployment are documented. Executing them against each approved exact profile and obtaining independent approval remain production work.
- Container image and CI/CD scanners
- CI exit-code policy
- Authenticated API/UI separation (API foundation complete in v0.24 and portable runner/broker mTLS with hot-reload lifecycle complete; user OIDC and dashboard implementation remain under M4/`PQC-042`–`PQC-050`)
- Immutable registration-only regional/industry/organization policy profile contract with tenant RLS and audit (complete; composition, evaluation, signed activation, and job binding remain)
- Asset ownership directory and authorized, auditable notification service
- Versioned extensible asset attributes and reviewed typed relationships in the control plane, with provenance, validity windows, tenant isolation, immutable history, and catalog API (foundation complete; bounded list/query, custom-type governance, and imports remain)
- Operation-aware classical-policy baseline for KDF/RNG/MAC/nonce/IV/certificate evidence and immutable registration-only organization policy profiles (complete), followed by profile composition/signed activation and bounded semantic dataflow extensions
- Agentless evidence ingestion with explicit source provenance, reviewed PQCScan/SARIF/CycloneDX projections, normalized-only forced-RLS persistence, and fail-closed posture (foundation complete); bounded native/import portfolio queries are complete under `PQC-044`, while signed importer identity, quarantine/DLP, vendor mappings, comparable-coverage certification and non-equivalent UI badges remain under the import/frontend workstreams
- Enterprise policy management is tracked in `BACKLOG.md` as `PQC-026` through `PQC-031`: lifecycle APIs, deterministic composition, assignments/exceptions, signed offline distribution, impact preview, and curated policy packs.
- Cryptographic-store inventory is tracked as `PQC-032` through `PQC-036`: provider-neutral observations, public TrustStores, opaque/in-place KeyStores, native Windows certificate/CNG/CSP collection, relationships, and continuous change detection.
- Standards interoperability is tracked as `PQC-037` through `PQC-040`: CycloneDX CBOM export, SARIF export/CI decisions, governed export envelopes, and individually reviewed additional projections.
- Complete product crypto agility is tracked as `PQC-041`: the executable catalog and source-import gate are built; algorithm-labelled enrollment schema migration, successor transport/certificate profiles, and operational activation/deprecation evidence remain.

## M4 — organization frontend and dashboard (in progress)

The frontend is a separate presentation and administration client over authenticated control-plane APIs. It never connects directly to PostgreSQL, runs scanners, interprets target code, selects tenant/provider/policy authority, accepts secret bodies, or computes/overrides RED/YELLOW/GREEN/GRAY. Production installation establishes managed-local private administration. Current administrators may later enable one managed-local, OIDC, SAML-brokered, LDAP or Active Directory primary profile per plane; external infrastructure and MFA are optional, assurance is explicit, and no provider falls back. ADRs 0113/0117/0127–0130/0164 and the administration documents define this lifecycle, private admin versus public user profiles, scope, emergency recovery, task/risk/approval rules and future sponsored-agent delegation.

- **M4.0 — architecture and prototype:** ADRs 0104–0115 cover the React/Go-BFF architecture, evaluation OIDC session, dashboard, administration boundary and local identity composition. `PQC-043C1A/B` now build installer-owned multi-admin activation, Argon2id, forced-RLS identity state, strict TLS forms, opaque sessions, logout and restart-safe local validation under one explicit evaluation profile. Production delegated identity/custody/proxy/deployment, complete browser qualification and signed packaging remain unqualified.
- **M4.1 — authenticated experience:** sources 0.62.0–0.100.0 add provider persistence/cutover plus a private read-only session-authenticated BFF. Next add one-use browser mutation intents, UI and separate automation. No production listener/session issuer is built.
- **M4.2 — enterprise context:** reviewed context and typed algorithm inventory are complete under `PQC-047A/A1`; `PQC-047A2` locally composes the real authenticated React path; and `PQC-047B` presents bounded history, exact server comparison and current one-hop relationships with separate capabilities. Next add verified owner-directory display and notification handoff while preserving non-equivalence and data minimization.
- **M4.2G — governed graph context:** `PQC-053` will join normalized evidence, exact policy decisions, current business/service/owner relationships and temporal provenance behind bounded server APIs. Human graph views precede provider-neutral read-only AI context; neither UI nor agent receives graph/database authority or computes posture.
- **M4.3 — governed administration:** the shell, explicit organization/deployment persona UX, separately activatable evaluation platform operator, strict role-scoped status, forced-RLS organization inventory, live API/PostgreSQL probes and separately authenticated tenant-free worker/collector freshness are built through `PQC-046B2A3/B2B2B`. Audit-delivery health plus `PQC-046C`–`PQC-046F` add production identity/access mappings, integrations/scans/schedules, policy/import workflows and minimized operations/audit/configuration history. Every mutation is domain-specific, idempotent, expected-version-bound and audited; secrets remain opaque custody references. `PQC-047C1/C2` separately add verified owners and notification handoff.
- **M4.3A — sponsored administrative agents, after human maturity:** `PQC-046G` adds distinct non-human identities, accountable sponsors, expiry-bound delegations, separate workload ingress and safe actor attribution. Read-only `OBSERVE` precedes `PROPOSE`; only individually approved catalog tasks may later receive bounded `EXECUTE`. Agents never reuse human sessions, self-approve, obtain universal admin or alter deterministic posture.
- **M4.4 — frontend quality and security:** `PQC-049A` now provides pinned Chromium, same-origin authenticated DTO interception, request/persistence/XSS/session-state assertions, keyboard/axe checks, exact phone reflow and zero-diff theme/detail baselines in isolated CI. Complete real cookie/CSP/CSRF/clickjacking/open-redirect/multi-tab tests, tenant/role/live identity denial, manual WCAG/screen-reader/zoom, supported browsers, large-portfolio pagination and performance budgets remain `PQC-048`/`PQC-049B`.
- **M4.5 — packaging and deployment:** produce locked reproducible builds, SBOM/provenance and signed immutable artifacts; enforce dependency/license/vulnerability policy; add privacy-safe telemetry and SLOs; qualify SaaS cache/CDN, dedicated/on-premises serving, air-gapped assets, upgrade, rollback and disaster recovery independently for every supported profile.

## M5 — product documentation and enablement (foundation built)

`PQC-051A` and ADR 0162 establish [Documentation home](docs/DOCUMENTATION_HOME.md) as the role-based entry point while the charter, architecture, schemas, ADRs, status, traceability and validation remain authoritative. Administrator, authentication, database, KMS, operator, developer and configuration guides now explain secure outcomes and link to maintained component/runbook detail. Future `PQC-051B/C` work expands exact procedures only when providers become executable and adds a versioned, accessible, air-gap-capable signed documentation artifact with automated link and release-banner checks.

## Enterprise evolution

Managed SaaS, dedicated, customer-cloud/BYOC, on-premises, air-gapped, and hybrid profiles share one codebase. Add RBAC/SSO, tenant isolation, audit logs, KMS-backed secrets, Kubernetes/cloud collectors, signed attestations, fleet policy, HA storage, governed rule distribution, and later explicit-tool AI agents without moving final readiness into generative logic.
