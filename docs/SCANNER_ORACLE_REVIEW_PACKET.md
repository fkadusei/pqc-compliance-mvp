# Scanner oracle review packets

## C5 source-only restic context handoff

Run `make scanner-c5-context-packet` to create a private ignored
`pqcscan-output/c5-context-review/restic-source-only-*/source-only-context-packet.json`.
The test verifies every admitted file against the pinned 544-file catalog
before writing a `0600` inventory. Give the reviewer this packet and the
unchanged `testdata/public_repositories/restic-v0.19.0-source/repo/` tree
first. Do **not** give them the adjacent `PROVENANCE.md`,
`restic_source_desired.json`,
`restic_source_observed.json`, current scanner reports or proposed C5 labels
until they freeze a source-only worksheet. The packet contains no author
site list, finding count or answer key.

Ask for file:line direct operations and lookalikes, source role, build
tags/test/debug/release context, source-evidenced purpose and separate
unknown selected-build/deployment/runtime state. The same independent
reviewer previously saw restic Stage 1/2 materials, so require an explicit
prior-exposure statement: this is a source-first **addendum**, not a new
blind holdout. Keep the completed worksheet, reviewer decision and any
comparison ledger outside Git. Only after its freeze compare the original
author anchors, native/non-cgo observations and report-1.7 candidate;
do not edit the original oracle to match output. No C5 approval, action
discount, general Go accuracy rate or production qualification follows
from generating this packet.

The source-only C5 worksheet and separate Stage 2 comparison were frozen
by the same non-author reviewer on 2026-10-08 and remain outside Git.
Their prior restic Stage 2 exposure is disclosed, so this remains an
addendum, not a new blind holdout. The scoped C5B decision approved the
comparison without changing the original worksheet or any runtime
contract: six grouped pre-scan author anchors agree with the worksheet,
while the selected JSON desired file's eleven site rows are a distinct
unit. Build scripts describe a recipe, not a verified shipped or deployed
binary; report-1.7 build/purpose stays `UNVERIFIED`. See [ADR 0271](adr/0271-restic-c5b-context-adjudication.md).

## B2G6C1 MarkupSafe version holdout handoff

Give a non-author reviewer the [blind catalog](../testdata/public_holdouts/markupsafe/catalog.json),
[provenance and licenses](../testdata/public_holdouts/markupsafe/PROVENANCE.md),
and the two pinned `repo/` trees **before** the reviewer sees the
[author-drafted desired](../internal/scanquality/testdata/markupsafe_holdout_desired.json)
or [observed checkpoint](../internal/scanquality/testdata/markupsafe_holdout_observed.json).
The reviewer should inspect every supported source file and a representative
sample of unsupported/ignored files, then freeze an independent worksheet:
exact direct cryptographic operations or explicit absence, negative regions,
purpose, build/runtime uncertainty, and whether the 2.1.5-to-3.0.4 packaging
change creates any distinct detection obligation. Only after freezing that
worksheet should they compare with native/non-cgo reports and adjudicate the
one/two fallback bounded-analysis failures and 21/16 unsupported files. Record any
disagreement, reviewer identity/independence, decision date and restricted
evidence reference. Do not edit the desired oracle merely to match output.

The original handoff was not a completed review. MarkupSafe is one public library
family, not a representative enterprise application; two correlated negative
versions cannot support a per-language precision/recall threshold. A fresh
positive application holdout and separately approved customer examples remain
open. `make scanner-markupsafe-holdout-report` writes version-labelled JSON/HTML
only under ignored `pqcscan-output/`; never commit those local reports or a
completed customer worksheet.

The MarkupSafe Stage 1 worksheet and Stage 2 decision were completed by a
non-author reviewer on 2026-10-06 and remain outside Git. The original
pre-scan oracle remains preserved; the [author-corrected whole-tree oracle](../internal/scanquality/testdata/markupsafe_holdout_adjudicated.json)
adds the 2.1.5 release-workflow SHA-256 site; the reviewer confirmed this
separate correction in a local addendum on 2026-10-06. The 3.0.4 empty
whole-tree row was approved. The observed checkpoint now
includes bounded relative failed-file identities, but the scanner still
misses the release-workflow site under whole-tree scope and remains GRAY.
This narrow decision does not approve a language cell or an accuracy threshold.

## B2G6C2 positive Go public-library handoff

The [complete securecookie v1.1.2 source tree and provenance](../testdata/public_repositories/gorilla-securecookie-v1.1.2/PROVENANCE.md)
was inspected in a separate non-author Stage 1 worksheet before the reviewer
saw the author's source proposal or native/non-cgo reports. The subsequent
Stage 2 decision accepted the original four HMAC/AES source findings as real
and identified four missing runtime semantics: MAC interface computation,
constant-time comparison, CTR stream operations and CSPRNG reads. Both
worksheets/decisions remain outside Git, with input digests retained there.
The author disclosed seeing aggregate reviewer site counts before drafting
exact expectations; agreement is not a second fully blind review.

ADR 0257 addresses only direct Go `crypto/rand` reads and
`crypto/subtle.ConstantTimeCompare` from this evidence. The pinned specimen
had six findings in both builds at C9F. ADR 0258 now represents the two
reviewed CTR constructor/adjacent-keystream regions as single source
observations, bringing the same unchanged tree to eight findings in each
build, zero failed files, one unsupported file and GRAY posture. New detector
interpretations are locally tested, not independently re-approved after
implementation. MAC interface, IV provenance, indirect AES and wider
applications remain separate.
No Go-wide precision/recall rate or production qualification follows.

## B2G6A source-first handoff

Run `make scanner-campaign-review-packet` to create a new ignored
`pqcscan-output/scanner-review/source-first-*/blind-source-manifest.json`.
The manifest binds eight pinned selection commits and snapshot hashes, 221
source-file hashes and sixteen selected file/line locations. It has no observed
findings, semantic answer key, approval or customer source. Give a non-author
reviewer that manifest and the pinned, licensed source under
`testdata/scanner_campaign/` **before** giving them campaign reports.

For each source file, the reviewer should record every actual direct use,
linked wrapper, non-security purpose, declaration-only value, negative region
and parser/build uncertainty. For each proposed site, record exact file/line,
algorithm, operation, safely known parameters, source-versus-runtime basis and
reasoning. Also record scanner extras and misses after the blind worksheet is
frozen. The reviewer must identify themselves, state their independence from
the oracle author, retain the source/worksheet identity and record agreements,
disagreements, approval decision and date in an approved evidence location.
Do not commit completed worksheets, customer source or local reports. Neither
this blank packet nor a Codex self-review is independent approval.

The companion `make scanner-negative-wave-report` writes separate native and
non-cgo summaries for eight original no-crypto applications. The initial B2G6A
run showed one Python quoted-string RSA false positive; B2G6B re-scans show
zero findings for all eight applications in both modes.
All sixteen files were inspected and every application stayed non-GREEN. The
negative-wave result is a defect-finding sample, not an ecosystem false-positive
rate. Additional real applications, version/build variants and fresh holdouts
remain required before threshold approval.

**C8C3 review:** independently adjudicate static API ownership/arity/source versus
candidate role, SHA-3 factory versus hashing, unknown key/tag/purpose and exact
ASP.NET SHA-1 rule replacement. The 13 synthetic calls and unchanged public counts
are local evidence, not an approved accuracy rate or runtime/FIPS qualification.
Wider framework/overload/context remains C8C4; see ADR 0246.

**C8C2 review:** independently adjudicate selected construction/request roles,
source generation versus runtime success, unowned candidates, per-call identity,
metadata conservation and policy/dashboard/presentation basis. Twelve synthetic
sites and unchanged public observations are local evidence, not approved ecosystem
accuracy. Wider overload/framework/field/global-using and configuration DTO work
remain C8C4; see ADR 0245.

**C8C1 review:** adjudicate direct framework/ASP.NET PBKDF2 ownership, overload
layout, public literal selector/count, unknown candidate and per-call identity
independently. Four unchanged ASP.NET locations now have unknown parameters,
not proven constant/wrapper/field or runtime behavior. Seven synthetic manual
fixture calls and separate adversarial expectations are not a .NET accuracy rate.
C8C2–4 and non-author review remain open; see ADR 0244 and SCANNER_QUALITY.md.

**C8B review:** both modes now represent all nine unchanged Otp.NET API locations.
Review factory-versus-operation roles, declared-versus-implemented digests and
RNG API-versus-entropy independently; the private hash helper is not proven live.
SHA-1 security-use failure does not establish its runtime purpose. Reserved
ASP.NET RNG additions and preserved prior tuples require adjudication, not blanket
accuracy approval. Generic Random overwrite, wrappers and requested byte mappings
remain distinct from crypto generation/key-strength evidence.

**C8A review:** unchanged Otp.NET now represents four of nine authored API sites
(three UNKNOWN-operation factories plus one generic-digest computation). Five
hash/RNG sites remain missing. Review LOW/UNKNOWN unresolved receiver candidates
separately from established primitive observations. Frozen prior-campaign tuples
are conservation evidence, not true positives; future false-positive removals need
source-backed adjudication. No independent approval is implied by regression.

**Broad wave B2G5:** [campaign evidence](SCANNER_CAMPAIGN.md) adds eight pinned
production-source selections across all current languages (221 source files).
Sixteen pre-scan location probes have six represented/ten unrepresented sites in
both modes; they are not complete correctness oracles. Independently adjudicate
algorithms/operations/parameters, negatives and native/fallback extras before
threshold claims. Two selections are reserved from tuning; do not manufacture
reviewer approval or statistical representativeness. The existing desired oracles
below remain separate/unchanged.

Status: prepared for independent review, **not independently reviewed or production-qualified**. PQC-052B2F/B2G1/B2G2A, 2026-10-01.

## What a reviewer can inspect

| Evidence set | Authoritative input | What it tests | Important limit |
| --- | --- | --- | --- |
| 39 small JSON cases | [`internal/scanquality/corpus.json`](../internal/scanquality/corpus.json), [`manifests.json`](../internal/scanquality/manifests.json), [`public/go/PROVENANCE.md`](../internal/scanquality/public/go/PROVENANCE.md) | Rule/line/selected parameter and exact direct-declaration oracles | Small examples; public Go sources are pinned and licensed, not whole repositories |
| Fifteen multi-file synthetic repositories | [`internal/scanquality/testdata/repositories.json`](../internal/scanquality/testdata/repositories.json) | Source/declaration separation, local wrapper gap, Java/.NET attribution, build-tagged/generated/vendor/output scope, compact JavaScript and eight no-crypto applications | Test-only files, not customer builds or runtime execution |
| One pinned whole public repository candidate | [`google/uuid v1.6.0`](../testdata/public_repositories/google-uuid-v1.6.0/PROVENANCE.md), [`public_repository_test.go`](../internal/scanquality/public_repository_test.go) | Two direct MD5/SHA-1 source calls, 31-file tracked snapshot, test-only wrapper/RNG review questions and explicit incomplete coverage | BSD-licensed small Go module; author-reviewed direct oracle, not independent or representative-enterprise acceptance |
| Second pinned whole public repository candidate | [`browserify/createHmac v1.1.7`](../testdata/public_repositories/browserify-create-hmac-v1.1.7/PROVENANCE.md), [`public_repository_javascript_test.go`](../internal/scanquality/public_repository_javascript_test.go) | Five authored HMAC implementation/test-only sites; native zero detections versus lexical 12 candidates; exact incomplete coverage | MIT-licensed small JavaScript module; desired site roles and HMAC-MD5 context need non-author review |
| JavaScript HMAC C6A post-repair checkpoint | [ADR 0235](adr/0235-bounded-javascript-hmac-call-attribution.md), unchanged pinned repository and oracle | Native and non-cgo now each produce two desired constructor findings, zero extras and three misses; incomplete coverage/PQC GRAY | Independent reviewer must still decide cross-file `Legacy`/wrapper semantics, test-only treatment and HMAC-MD5 context; not an accepted ecosystem rate |
| JavaScript HMAC C6B local-module checkpoint | [ADR 0236](adr/0236-bounded-javascript-local-module-hmac-resolution.md), unchanged pinned repository and five-site oracle | Both modes match five desired sites with zero extras; explicit HMAC-MD5 at `browser.js` 59; dynamic test consumers retain unknown digest; incomplete coverage/PQC GRAY | Independent test-only/purpose adjudication, module-form breadth and representative thresholds remain unapproved |
| Third pinned whole repository: Java/JCA | [Java OTP provenance](../testdata/public_repositories/jchambers-java-otp-1.0.0/PROVENANCE.md), [desired oracle](../internal/scanquality/testdata/java_otp_desired.json), [regression test](../internal/scanquality/public_repository_java_test.go) | C7B matches six sites with zero extras, four source-file records and no dependencies; explicit 512-bit request captured without strength proof; computed size/cross-class algorithms remain unknown; incomplete all-GRAY | Factory/purpose roles, requests versus generated properties, broader dataflow and Java representativeness still need non-author review |
| Certificate/TLS integration scenarios | [`internal/scanquality/transport_test.go`](../internal/scanquality/transport_test.go) | Public certificate parameters and local in-memory TLS trust/name/group outcomes | Outside JSON precision/recall denominators; no live network or private-key serialization |
| Fourth pinned whole specimen: C#/.NET | [Otp.NET provenance/licensing](../testdata/public_repositories/kspearrin-otp-net-v1.2.0/PROVENANCE.md), [desired oracle](../internal/scanquality/testdata/dotnet_otp_desired.json), [checkpoint](../internal/scanquality/public_repository_dotnet_test.go) | Nine desired direct APIs versus three observed HMAC constructors in both modes; six unrepresented, incorrect HIGH constructor operation, unknown key/tag/strength and incomplete .sln coverage | Historical mixed-notice source collection, not recommended dependency/current-runtime evidence; constructor versus operation, unreferenced hash purpose, RNG/overwrite and byte-length roles require independent review |
| Versioned public holdout | [MarkupSafe provenance](../testdata/public_holdouts/markupsafe/PROVENANCE.md), [blind catalog](../testdata/public_holdouts/markupsafe/catalog.json), [original desired](../internal/scanquality/testdata/markupsafe_holdout_desired.json), [corrected desired](../internal/scanquality/testdata/markupsafe_holdout_adjudicated.json), [observed](../internal/scanquality/testdata/markupsafe_holdout_observed.json) | Complete 2.1.5/3.0.4 trees, one reviewed release SHA-256 site, zero observed findings, native/fallback coverage differences | Narrow non-author decision and correction confirmation cover these two trees only. One correlated family, no positive recall, language-cell approval or enterprise application inference |
| Fresh positive Go public-library holdout | [securecookie provenance](../testdata/public_repositories/gorilla-securecookie-v1.1.2/PROVENANCE.md), [regression test](../internal/scanquality/public_repository_securecookie_test.go) | Independently reviewed complete 14-file source; four original true findings, D2/D4 and two reviewed CTR region additions, two builds with eight current findings and GRAY | MAC interface, IV provenance and conditional AES remain; the author proposal was partly unblinded by aggregate counts. Not a representative enterprise application or Go accuracy rate |
| Resource and cancellation scenarios | [`internal/scanquality/resource_test.go`](../internal/scanquality/resource_test.go), [`internal/scanner/repository/repository_test.go`](../internal/scanner/repository/repository_test.go) | 2-MiB file, 50-MiB aggregate, opaque container markers, failed coverage and cancellation | Synthetic sparse files; not enterprise-scale latency or memory acceptance |

Desired answers are authored in `corpus.json`, `manifests.json`, `repositories.json`, `testdata/java_otp_desired.json` and the scenario assertions. Native and non-cgo **observed** checkpoints are separate in `testdata/baseline-cgo-native.json`, `testdata/baseline-non-cgo-fallback.json` and the whole/repository-shaped fixture assertions. A passing regression means observations match the checkpoint, not that every desired answer was found. Do not make a defect disappear by changing the desired oracle to the scanner output.

The build-tagged Go fixture expects *both* Linux and Windows source calls in inventory; it does not assert both execute in one build. Generated source under the authorized root is inspected. Vendor, `dist` and `build` directories are excluded by scope, and README content is ignored; those exclusions are not true negatives for algorithm semantics. The compact JavaScript fixture contains one real RSA call and an inert EC-looking string, with a readable positive control. Both parser modes currently match these small expected findings and parameters, but that is not a per-language accuracy rate.

For the whole `google/uuid` candidate, independently adjudicate whether calls to `NewMD5` and `NewSHA1` in `uuid_test.go` are additional test-only finding sites, linked consumers, or outside the direct-primitive metric. Review the two `crypto/rand.Reader` assignments as positive cryptographic RNG inventory gaps, not as `insecure-rng`. Inspect whether MD5/SHA-1 used to make name-based UUIDs is a non-security context; the current classical/standards RED output is an observed deterministic result, **not** independently approved purpose classification. `CONTRIBUTORS` and `.github/CODEOWNERS` are unsupported extensionless files, so the full scan remains coverage-incomplete/PQC GRAY. These questions must be recorded before any oracle correction or threshold claim.

For the whole `browserify/createHmac` candidate, adjudicate three implementation constructor sites (`browser.js` 56/59/61) separately from two test-only `createHmac(...)` calls (`test.js` 16/33). Before C6A, native missed all five and fallback matched four with eight extras. C6A found only lines 56/61. C6B now matches all five and retains HMAC-MD5 at line 59 under the existing enforced policy. Decide whether test calls are separate uses or linked consumers, whether `index.js` is only an API export, and whether the policy purpose/parameter interpretation needs refinement. `.npmignore` is unsupported, so both modes remain coverage-incomplete/PQC GRAY. Five bounded matches and zero extras in this small sample do not prove full inventory or ecosystem acceptance.

## Independent-review procedure

For Otp.NET, adjudicate constructors separately from ComputeHash, hash/RNG
factories/use and domain wrappers. Requested byte lengths 20/32/64 and OTP digit
counts are not measured key strength. Lack of source callers for a private hash
helper is not runtime-absence proof; generic Random in overwrite is not positive
key-generation evidence or secure clearing approval. Review memory-protection
comments against implementation rather than trusting prose. The absent signing
reference is metadata only. Preserve MIT/Devin Martin notices and Base32's
Stack Overflow/CC BY-SA attribution; do not import fixture code into the product.
Three observed constructor findings cannot qualify current .NET/build/provider
variants or authorize correction of the independent worksheet to match output.

For Java OTP, adjudicate the four generic MAC and two symmetric-key factory sites by their library/example/availability/benchmark roles. C7A matches all six as neutral inventory, not approved HMAC-use labels or runtime proof. Review whether `doFinal`, `generateKey` and wrapper consumers should be additional or linked observations; which constant/receiver paths safely resolve algorithms; how `init(512)` differs from `getMacLength() * 8`; and what active Maven/JVM/provider evidence would be required. Public RFC vectors do not establish live keys or entropy. No independent accuracy approval is implied by the passing checkpoint.

1. Record the exact Git commit, Go/tool versions, operating system, parser mode, support-matrix version and CryptoDB version. Review the pinned Go provenance and license before using public-source examples.
2. Without using scanner output as the answer key, inspect each source/manifest and record the expected crypto operation, rule, line, safely known parameters, whether evidence is active source, declaration, generated/build-conditional, or intentionally excluded, and any ambiguity.
3. Compare that independent worksheet to the authored oracle. Record disagreement as a separate proposed correction with source reasoning; preserve the prior oracle and observed checkpoint for review history.
4. Execute `make test-scanner-quality` in native and non-cgo modes, inspect the case-level outputs, and separately review the repository-shaped, transport and resource scenarios. Verify that no source, private-key body, credential, absolute path or raw provider material appears in measurement output.
5. Propose acceptance thresholds **per support-matrix cell and parser mode** only after adding approved representative positive and negative repositories, library/API versions, build/configuration variants, coverage and resource measurements. An aggregate passing number cannot qualify a weak cell.

Reviewer record to retain in the approved evidence system (do not prefill or commit customer source):

| Field | Reviewer entry |
| --- | --- |
| Reviewer identity and independence from oracle author | Pending |
| Exact source commit and fixture hashes | Pending |
| Reviewed case/profile IDs and parser modes | Pending |
| Oracle agreements and disagreements with rationale | Pending |
| Missing representative/library/build cases | Pending |
| Proposed per-cell thresholds and resource bounds | Pending |
| Approval decision, date and evidence location | Pending |

Customer or defense/financial-industry samples require explicit authorization, license and disclosure review, scoped acquisition and a restricted evidence location. Do not copy target source, credentials, key bodies or private reports into this repository or the review worksheet. No independent reviewer or customer sample has yet approved these oracles or thresholds. See [quality measurements](SCANNER_QUALITY.md), [support matrix](SCANNER_SUPPORT_MATRIX.md) and [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md).
