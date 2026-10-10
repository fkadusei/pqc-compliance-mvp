# Risk-based validation strategy

## Decision and current implementation

Select local validation by the actual changed behavior and its consumers, not by the active workstream name alone. Always run `make test-governance`, `git diff --check`, and review the complete diff. Record selected tests, outcomes, omissions and residual limitations in the validation record. Unknown impact selects the broader suite.

This policy replaces the release skill's blanket local full-suite requirement. GitHub CI currently still runs broad jobs on pull requests. Change-aware CI is planned, not implemented by this document. Existing required checks must pass; do not bypass protection or claim skipped checks passed.

## Gate selection

| Change | Required validation scope |
| --- | --- |
| Documentation only | Governance, whitespace, references and claim consistency; no runtime/browser suite unless executable examples or contracts changed |
| Scanner detector, collector or rule | Accuracy corpus and relevant fixtures; false positives/negatives and parameters; private-material exclusion, malformed/oversized input, bounds, cancellation and applicable fuzz/allocation tests; affected CLI, engine, policy and JSON/HTML report tests; affected-package vet and binary build |
| Parser or platform implementation | Scanner gates plus native parser execution on affected supported OS/architectures and non-cgo fallback tests; cross-builds alone do not prove runtime support |
| HTML report rendering | Scanner/report tests plus targeted browser checks for escaping, interaction and rendering; does not automatically require unrelated admin-login tests |
| Shared finding/schema/policy/API projection | Producer/consumer compatibility and affected downstream policy, acceptance, storage and dashboard tests; browser tests when visible behavior or its data contract changes |
| Frontend, BFF, authentication or browser contract | Relevant unit/contract, security and real-browser flows; database integration when persistence/authority changes |
| Shared dependencies, build, CI, security primitives or release packaging | Full regression baseline and all affected integration/platform/browser/security gates; assess transitive consumers |
| Release or scheduled regression | Full regression baseline, frontend/browser and applicable integration/platform suites; live production qualification remains separately authorized |

For scanner measurements, `make test-scanner-quality` runs native/non-cgo synthetic regression checkpoints. Passing those checkpoints is not evidence that known false positives or misses are acceptable. See [scanner quality](SCANNER_QUALITY.md).

For the receive-first report-1.7 boundary, `make test-report17-parity` runs
the pinned public-source CLI, scanner-quality, source-context, report and
signed-result packages in native and non-cgo builds. It is a required PR CI
step. Equal pinned observations and closed negative tests are not deployed
build, runtime-use, full-language accuracy or production qualification.
ADR 0278 adds the non-issuing action-review package to this native/non-cgo
gate. Its strict standalone JSON parser has separate local fuzz evidence;
adding it to the scheduled/manual campaign requires another reviewed budget
decision, not an uncounted target or skipped-step claim.
ADR 0279's non-issuing evidence preflight lives in the same package and
therefore runs in both builds. Fake resolvers test only binding and failure
semantics; they do not qualify authentication, policy authority or a
production-action decision. C12B2 will require its own integration,
replay, tenant-isolation, concurrency and rollback gates.
ADR 0280's registered-policy resolver still has no product caller. Its
cloud-free profile-content tests run in that parity gate; a focused
`TestPostgresControlPlaneLifecycle` subtest must also prove the actual
forced-RLS registry reader and cross-tenant/digest denial. The selection
source there is synthetic, not authenticated policy authority.
ADR 0281's result/receipt grant change requires the real PostgreSQL
lifecycle: effective SELECT/INSERT-only grants, direct mutation privilege
denials, preserved row counts and successful acceptance/exact retry.
The migration catalog test is a textual guard, not privilege evidence.

ADR 0282's dormant accepted-hybrid revalidation requires unit signature,
digest/chronology/policy/rollback denials, non-mutation and an explicit
creator-authentication counterexample, plus the actual app-role PostgreSQL
read-only tenant snapshot, restored disposable row mutations and existing
hosted policy acceptance. Preserve normal exact receipt retry, and run the
AST no-product-caller tripwire and native/non-cgo execution tests. No current
actor, guarded INSERT, allocation/load or production claim follows.

Scheduled/manual fuzz campaigns have a wall-clock limit that must include
their summed target durations plus setup and compilation. Check each job's
actual completion, not only successful preceding targets: skipped, timed-out
or cancelled fuzz cannot be reported as passed. ADR 0262 records the first
budget correction and local source-role parser target. Fuzzing is bounded
adversarial evidence, not exhaustive accuracy or production qualification.
ADR 0277 adds signed-result parsing as target sixteen under the same
20-minute cap. Its 570 seconds of requested fuzz time leave 630 seconds
of setup headroom; only all sixteen successful target steps and a successful
complete workflow on an exact commit qualify that bounded campaign.

Use the [release-validation skill](../.agents/skills/pqc-release-validation/SKILL.md) for the full baseline and domain-specific gates. Database, cloud, Kubernetes and live-provider tests apply only when their boundary is affected or the qualification/release scope requires them. Test selection never authorizes external scanning or resource creation.

## Planned change-aware CI acceptance

ADR 0286's shared review reader requires equivalence of extracted core bodies,
AST one-snapshot/no-consumer checks, actual managed-local plus policy-bound hybrid
acceptance, signature/projection/receipt/credential substitutions, exact restored
state, compatibility rollback with intact ordinary retry, historical key
revocation, controlled commit between cores and concurrent non-mutation. Run the
new lifecycle uncached plus standalone regressions/full PostgreSQL, affected
race/non-cgo and Go/vet/governance. No new public parser, dependency, OS adapter
or product route; browser/live provider/fuzz campaign qualification is separate.

ADR 0285's uncalled current-selection reader requires actual managed-local
password/session/group and policy-bound-job PostgreSQL evidence, wrong proof/
tenant/reader/tuple, revocation/freshness/custody/metadata substitutions,
exact-restored disposable mutations, concurrent non-mutation, creator-provenance
counterexample and no-product-caller tripwire. Run it uncached in postgres-test,
plus affected race/non-cgo, current PostgreSQL regression and Go/vet/governance
gates. No public handler, parser format, dependency or OS adapter changes;
browser/live-provider/new-fuzz/platform-runtime qualification is not implied.

ADR 0283 changes current persistence authority: run migrations, uncached
TestPostgresCreationAuthority and full PostgreSQL regression plus affected
race/native/non-cgo/API builds and broader Go regression. Prove table+column
42501 denial, SET ROLE/cross-purpose/wrong-source rejection, expiry/membership
drift before callback, rollback and intact dispatch/acceptance/retry/history.
Verify temporary LOGIN cleanup. Live-source tests require separately provisioned
sources and explicit authorization; a compile check is not live qualification.

- Use reviewed changed-path and dependency/contract mappings, not PR labels or contributor-selected exemptions. Handle additions, deletions and renames.
- Unknown paths, incomplete diffs or classifier failures select the full suite. CI/build/dependency/security and classifier changes also select full validation.
- Keep a stable required aggregate gate: every selected job must succeed; failed, cancelled, missing or unexpectedly skipped selected jobs cannot pass it. Preserve branch protection.
- Test the classifier with documentation-only, scanner-only, shared-schema, browser, dependency and unknown-change cases before enabling selective execution.
- Keep full scheduled/manual regression and release checks; selection does not weaken production qualification requirements.

No runtime, posture, trust boundary, schema or deployment behavior changes with this policy.
