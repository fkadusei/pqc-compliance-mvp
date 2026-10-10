# ADR 0288: RESTIC-SCANNER-1 four-family source evidence

Date: 2026-10-10
Status: fixed implementation and non-author acceptance complete; final publication CI/merge gated

## Fixed outcome

Implement the existing RESTIC-SCANNER-1 checklist on one delivery branch.
No child milestone, C12 continuation, TLS configuration, new target application,
hosted report-1.7/job-1.3 activation or remediation is added. PR #259 completed
CI `38080043750` and merged without overrides as
`ffe6c828546a9043690523ebd7eacc236dfc4b12` before implementation began.

Before tuning, commit `4c7a56e` froze the author-proposed source-location ledger:
`internal/scanquality/testdata/restic_scanner_1_expected.json`, SHA-256
`7db9f8ec4a10c6c5b1d0620fd3460a29a253d20c0aa6008cd34e1692b626ba56`.
Independent standard-Go-parser inventory verifies the literal sites without
using detector output. This is not independent authorship or blind approval.
The existing expected/observed files and 544-file source catalog remain unchanged.

## Source admission and failure semantics

Go AST v7 labels only six direct forms: exact-import unshadowed scrypt.Key
(six args), poly1305.Sum/Verify (three), sha256.New (zero)/Sum256 (one), and
OpenPGP CheckArmoredDetachedSignature (three). Dot/function-value aliases,
lookalike imports, shadows, ellipsis and wrong arity have no new-rule authority.
Imports and same-file lexical ownership are syntactic, not type/build checking.
Malformed Go fallback cannot emit these rules; it does not qualify this surface.

Arguments and enclosing wrappers are opaque, including malformed sensitive
variants. The sole numeric exception is directly written non-secret integer
scrypt request literals bounded to 0..1e9 and normalized to decimal. Constants,
expressions, negative/oversized literals and runtime N/r/p/output stay unknown.
Requested output bytes are never actual key size or strength. No password,
salt, message, key, signature or public-key body is inspected or retained.
One source call has one ordinal-bearing ID; same-line calls are not coalesced.
The existing shared 1,024-source-call cap retains bounded observations and closes
coverage on overflow; cancellation does not publish a successful scan.

## Interpretation and compatibility

CryptoDB 1.24.0, support matrix 1.31.0 and classical profile 1.22.0 version the
new source interpretation. Existing Go collectors keep v4/v5/v6 and original
identities. No dependency, report schema, source version, persistence or authority
changes. New source calls remain PQC GRAY and classical/standards review-required;
no inferred FIPS approval, actual KDF cost/key strength, correct MAC/nonce use,
hash stream completion or OpenPGP underlying signature algorithm.
SHA construction has UNKNOWN/LOW operation, Sum256 has hashing/HIGH; source
request/computation/verification roles are not successful runtime execution.
The metadata-only projection admits only the exact role/algorithm/typed tuple;
extra inferred parameters or substituted facts fail the closed interpretation.

## Fixed specimen accounting

Native and non-cgo now represent all 23 frozen API locations: scrypt 1,
Poly1305 2, SHA-256 19, OpenPGP 1. The original 36 finding locations/detectors
are retained, yielding 59 findings and 27 per-file CBOM components. Coverage
stays 544 discovered / 540 scanned / four skipped / three ignored / one manifest.
Seven genuine MD5 findings remain classical RED; PQC stays GRAY. Local test-file
labels grow 18→28 solely from ten new SHA-256 test-file locations; 31 remain
unresolved. The original 18-ID checksum is still asserted. Labels cannot grant
purpose, build selection, suppression or action discounts; old hosted denials stay.

The review's eight-SHA headline and 41 operation-region ledger are not this
19-direct-call denominator. Two of the 19 live in backend test helpers without
_test.go suffixes; seven have other non-test filenames; neither proves purpose.
All frozen reviewer records remain untouched. Counting reconciliation is inside
this milestone, not a new review stage. Original synthetic case/profile outcomes
remain identical across the explicit rules/matrix metadata migration; historical
baseline JSONs are preserved, not silently regenerated as expected answers.

## Delivery and limits

`make restic-acceptance` builds both CLI modes and runs each twice, verifies
canonical findings/coverage/posture/companions, exact matched/missed/extra sites
and private output permissions, and produces local JSON/HTML comparisons.
The reproducible before column is the frozen historical observation checkpoint,
not a secretly rebuilt old binary. Fresh actual untuned native/non-cgo reports
were also retained locally before detector changes. Runs record source commit
and dirty-tree state; final review evidence must name the exact delivered head.

One final non-author package covers the complete diff, frozen ledger, actual
reports, negative/resource/parity/fuzz evidence and disagreements. Prior exposure
must be disclosed; the familiar public specimen is not a fresh blind holdout.
Required corrections stay on this milestone branch. Do not merge its code before
the final required CI and non-author review pass. No Go-wide accuracy threshold,
whole-upstream verdict, production readiness or absence-of-vulnerabilities claim.

## Final acceptance — 2026-10-10

Continuing non-author reviewer `independent-review-agent@pqcscan/2026-10-07`
returned **APPROVE**, no required corrections, for complete PR #260 head
`eeca5be689f628b083ed89c18afc080bea4d6bb6` over
`ffe6c828546a9043690523ebd7eacc236dfc4b12`. Restricted unchanged decision
SHA-256: `10abcf48eafde6b652fe730ad74253e3adeba18914da59377fbee3eb856a26e9`.
The source ledger hash above matched an independently reproduced 23-site
standard-Go-parser inventory. The reviewer executed the actual four-run
acceptance on the clean head and matched the author's 59-ID set, plus full
uncached Go, affected race/vet and targeted safety/metadata/boundary tests.
Reviewer-reported 15-second source fuzz passed at 305,389 executions; a separate
10-second non-cgo fuzz also passed. These are reviewer-recorded executions,
distinct from the author's local runs; same continuing reviewer, no second human.
The familiar specimen remains non-blind and not a Go-wide qualification.

Independent live code-head CI `38083165881` completed SUCCESS: required test,
browser and three parser platforms passed; fuzz SKIPPED, not a campaign pass.
CI is verified separately, not inferred from the review's time-of-freeze wording.
This follow-up changes documentation only; final publication CI/protections must
still pass before protected merge. No additional reviewer exchange or nested
work is required for this record. Stop after delivery of this fixed milestone.

Non-blocking notes retained: 27 CBOM components is measured, not test-pinned
(the historical floor remains 18); scrypt's hand parser is fail-closed;
finding confidence HIGH denotes owned source attribution while SHA constructor
operation confidence LOW denotes unknown actual operation; facts are bounded
by the shared call budget; the acceptance verifier records git HEAD/dirty state.
These notes do not authorize modifying historical oracles or expanding scope.

Exact-source annotations preserve the frozen record: there are three profile
version changes (CryptoDB/matrix/classical), not two; the same-line test has one
Sum256 plus two New calls (not two Sum256), still three distinct SHA facts.
No source-label/CBOM authority, TLS, C12, hosted-1.7/job-1.3 or production
qualification follows. All standing activation conditions remain deferred.
