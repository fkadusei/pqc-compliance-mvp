# Scanner quality measurements

## RESTIC-SCANNER-1 implementation checkpoint (ADR 0288)

One delivery branch now matches all 23 pre-tuning proposed direct API sites:
scrypt 1, Poly1305 2, SHA-256 19, OpenPGP 1. The earlier 36 location/detector
tuples remain; 59 total, 27 CBOM components, unchanged 544/540/four-skipped
coverage, seven MD5 RED and PQC GRAY. Four real CLI scans (native/non-cgo twice)
have identical canonical evidence. The original 18 test-file ID digest remains;
ten new SHA test-file findings increase context to 28, with no purpose/action
discount. The nineteen SHA calls are not the review's eight operation-site
headline; two occur in backend test helpers and seven other non-test files.

Frozen expected ledger commit 4c7a56e, SHA-256 7db9f8ec…; originals unchanged.
Synthetic cases/profile results remain exact across explicitly pinned old/new
matrix/rules metadata. Bounded source and private-material fuzz passed locally;
no new scheduled fuzz target or fresh whole CI-campaign pass is claimed.
`make restic-acceptance` exports only private ignored JSON/HTML and before/after
tables. Before is the frozen historical observation checkpoint; actual fresh
pre-tuning reports are retained separately locally. Final non-author review,
final CI and all ecosystem/production qualification remain separate.

Final scoped APPROVE (2026-10-10) independently reproduced the 23-site source
ledger and actual four CLI runs on clean eeca5be…, including matching the
author's 59-ID set and pre-tuning baseline. Reviewer executed full Go/race/vet,
targeted safety tests and bounded source fuzz (305,389 reported executions).
No required corrections; informational CBOM-floor/dual-confidence/parser/head
notes are retained in ADR 0288. Same continuing reviewer, no second human or
fresh blind holdout. Code-head CI 38083165881 passed; skipped PR fuzz is not a
campaign pass. Final documentation publication still needs its own CI gate.

## Fixed next scanner milestone — RESTIC-SCANNER-1

The source-context/action-authority groundwork phase is closed at merged #258
(ADR 0287), not activated. [RESTIC-SCANNER-1](RESTIC_SCANNER_MILESTONE.md) is
one planned milestone for scrypt, Poly1305, SHA-256 and OpenPGP in the unchanged
544-file restic selection. Freeze direct-site expectations before tuning;
the review's operation-unit totals and selected eleven anchors are not a complete
API-location denominator. Preserve the 36 baseline observations and honest
coverage/GRAY; never discount test-file MD5 or infer deployment/purpose.
Acceptance requires paired repeatable native/non-cgo CLI JSON/HTML, before/after
matched/missed/extra site counts, adversarial/resource/fuzz/regression evidence
and one final non-author review. No detector improvement is claimed by this plan.
TLS, C12/hosted activation and fresh ecosystem holdouts are outside this scope.

## C3 receive-first finding source-context checkpoint

ADR 0263 defines report-1.7 validation without enabling a scanner producer
or hosted acceptance. A test constructs the proposed context from the same
pinned restic CLI report: 36 unchanged findings, 18 exact Go test-file IDs,
seven classical-RED calls and PQC GRAY. Context entries contain IDs only;
build selection and purpose stay UNVERIFIED. Forged labels/counts, wrong
source/detector, old report versions and legacy result-envelope carriage
fail. A bounded new report-1.7 JSON fuzz target passes locally; its first
fifteen-target GitHub campaign remains unverified. This does not improve the
known scrypt, Poly1305, SHA-256 or OpenPGP detection gaps, measure a Go-wide
rate or approve production action counts.

## Local source-role parser fuzz checkpoint

ADR 0262 adds a bounded fuzz target for the opt-in source-role JSON companion.
The validator now rejects oversized, invalid-UTF-8, duplicate-key, deep and
over-tokenized input before its strict schema and count/path/role checks.
Local `make fuzz` completed every configured target, including this new
parser and the existing private-key exclusion target, without a failure in
their bounded windows. This is parser robustness evidence only: it does not
improve restic detection recall, prove source roles from a deployed build,
reduce the seven classical-RED calls or establish an ecosystem accuracy rate.
Manual main-branch CI run `37633768760` passed all fourteen fuzz targets and
the full workflow after the timeout fix; earlier cancelled runs are not
counted as passing. One bounded campaign does not prove exhaustive parser
or scanner quality.

## C2 local Go test-source role preview

ADR 0261 adds opt-in `--source-roles` after the normal repository scan. The
unchanged pinned restic v0.19.0 source produces 36 findings: 18 have an exact
Go AST plus `_test.go` filename basis and 18 remain role-unresolved. This
includes three independently reviewed MD5 test-file calls; the four reviewed
cloud-protocol MD5 calls still appear in the ordinary findings. Classical
RED remains seven and PQC remains GRAY. The companion is private, local and
not part of the signed report, so this is **not** a production action-count
change, purpose adjudication or deployment-build verdict. Other reviewed
scrypt, Poly1305, SHA-256 and OpenPGP misses are unchanged.

The sidecar is bounded to 512 sorted safe paths/IDs, with total-role and
withheld counts. Unsafe names are not printed. `GO_TEST_SOURCE` is a Go
tooling filename fact only; debug-looking files, ordinary `.go` files and
other languages are unresolved. False detector identifiers and target-prose
claims cannot grant a test role. Neither zero findings nor a test suffix can
turn incomplete coverage GREEN. A signed finding-context/action policy needs
independent review and separate compatibility work.

## C2 local skipped/ignored path-detail checkpoint

ADR 0260 adds optional local `--coverage-paths` without revising the signed
report schema or deterministic posture. A fresh scan of the pinned restic
source writes a private version-1.0.0 companion with exactly four paths:
`LICENSE`, root and nested `README.md` are intentionally ignored; `go.mod`
is a manifest candidate analyzed separately. The companion reports four
skipped, three intentionally ignored and zero withheld, matching the ordinary
544/540/4/3 report; the 36 findings, PQC GRAY and classical RED remain
unchanged. Main JSON has no path-detail field. A selected local HTML report
links the companion but does not embed its path text.

Path names are target-controlled and may be sensitive. Capture is CLI opt-in,
root-relative/ASCII/192-byte bounded, capped at 256 entries, and withholds
unsafe/secret-looking names while conserving the counts. The companion is
not signed or persisted; aggregate counts remain the only hosted evidence.
This explains this specimen's skipped files but does not measure Go accuracy,
prove a runtime build or authorize GREEN. Hosted path disclosure and the
test/debug production-action problem remain separate work.

## B2G6C2 offline public-application regression admission

[ADR 0259](adr/0259-restic-application-source-regression.md) retains the
reviewed 544-file restic v0.19.0 text selection under test-only `testdata/`.
The exact original BSD-2-Clause license, upstream commit/tree, 536 Go files,
four root files, three CI workflows and nested README are pinned by a
per-file mode/size/SHA-256 catalog and sorted snapshot identity. A one-time
offline admission path checks a clean pinned Git tree, source bytes, paths,
regular modes, UTF-8/NUL and private-key markers before publishing; ordinary
tests never access the upstream network or execute target code. The source
snapshot is 2,425,527 bytes; binary/archived backup fixtures and 806 other
upstream blobs remain excluded.

A separate selected-anchor file records reviewer-adjudicated real operations
and negative controls; it is not the complete restricted worksheet. A
distinct observed checkpoint preserves the current native/non-cgo 36 findings,
544/540/4/3 coverage, 18 CBOM components, PQC GRAY and classical/standards
RED. Tests recheck all source identities, repeat the real scan twice in each
build mode, validate JSON/HTML and private-material exclusion, and deny
silent changes to the current observed tuples. The known scrypt, Poly1305,
SHA-256 and OpenPGP misses remain; test-only MD5 is still in the RED action
group. Passing regression means stable observations, **not** a correct or
complete application inventory.

The independent workflow addendum's file-level zero-direct-crypto verdict is
retained, but several physical line counts/citations differ from the pinned
bytes. A separate reviewer citation correction is requested; tests pin only
the workflow paths, not those unverified line references. No full upstream
tree, runtime build selection, Go-wide accuracy rate or production
qualification is established.

## B2G6C2 independently reviewed restic application selection

A non-author reviewer froze a source-first worksheet for restic v0.19.0 at
commit `12875cc48ed34111f71fe94a24a47ad11660f3a4` before seeing the
author anchors or native/non-cgo reports. Their later Stage 2 decision verified
all 36 reported Go finding locations in both modes as real calls, with no
Go-site extras. Both modes emitted the same findings, coverage and posture:
PQC GRAY and classical RED from seven MD5 calls. The review identified
unrepresented scrypt key derivation, Poly1305 authentication, eight SHA-256
sites and OpenPGP verification. The later independent addendum clarifies
OpenPGP as an in-cell source gap. TLS configuration, including
`InsecureSkipVerify`, needs an explicit support-matrix decision. This is
source-only evidence, not a restic security verdict or a Go-wide rate.

The later C5B source-context addendum independently compared a frozen
worksheet with six **grouped** pre-scan author anchors and the unchanged
native/non-cgo observations. It agreed on those anchors and preserved
36/36 true-positive locations and the known misses. The selected desired
JSON has eleven individual rows; it is not the six-group unit or a complete
site oracle. The reviewer newly documented debug/build-tag context absent
from findings. `selfupdate` in release scripts is recipe evidence, not
attestation of a shipped or customer binary; actual build selection and
runtime use remain unknown. No test/debug label discounts classical RED
or changes report-1.7 `UNVERIFIED` build/purpose. The decision is scoped
to this pinned selection, not a Go-wide threshold or product qualification.

Detection correctness is not posture-context correctness. Four production
MD5 sites serve cloud-provider protocol/content hashes, while three real
MD5 calls are test-only. The reviewer accepted conservative RED for the
former but disputed counting the latter as production action required.
Debug-only CTR decryption is likewise not distinguished from ordinary
application source. Do not erase true findings or infer runtime/build
selection from file names alone; a versioned source-role and deterministic
posture decision needs its own design and tests.

The review's file-scope accounting has a separate frozen correction. The
intended selection was 536 Go files plus four root files (**540**, not 541).
The actual sparse checkout contained 544 non-Git files because three CI
workflow YAMLs and `docker/README.md` were also admitted. Scanner code and
checkout inventory reconstruct 540 scanned = 536 Go + `go.sum` + three
workflows; four skipped = `go.mod` (one analyzed manifest), root LICENSE,
root README and nested README; three of those skips are intentional ignores.
The original Stage 2 review explicitly excluded CI. A separate independent
addendum read all three workflows and found zero direct in-tree cryptographic
operations, so their zero scanner findings do not add misses to this exact
specimen. `docker.yml` delegates SLSA provenance signing to an external
workflow; `tests.yml` contains credential/base64 plumbing and a go.mod/go.sum
diff, not direct hashing. The addendum closes the local counter discrepancy,
not the product need for path-level skipped/ignored identities. Remaining
upstream files, binaries, archives and deployment/runtime behavior are not
qualified. Frozen worksheets, decisions, addendum, original author anchors
and reports remain outside Git and unchanged. No detector, ruleset, policy or
schema changed.

## C9G bounded Go CTR stream/mode source checkpoint

The same [complete independently reviewed securecookie tree](../testdata/public_repositories/gorilla-securecookie-v1.1.2/PROVENANCE.md)
now contributes two `crypto/cipher.NewCTR` source findings at
`securecookie.go:402` and `:420` in both Go builds. Each constructor is
one logical observation; an immediately following `XORKeyStream` on the exact
same local variable in the same lexical block changes that one finding to a
transform-source role, not a second finding. The decrypt-region `if` block
is analyzed as its own lexical block without claiming it executed. Both
builds move six→eight findings, retain zero failed files, one unsupported
`.editorconfig`, and remain GRAY. The review identified these two source
regions, but the new detector's broader behavior is locally tested, not
independently re-approved after implementation.

`CTR (block algorithm unresolved)` is a source mode label, not an AES-CTR
or safe-encryption verdict. Block/key properties, IV origin/uniqueness,
encrypt-versus-decrypt direction, authentication and runtime execution remain
unknown. The typed report parameter contract does not add CTR mode; only the
closed algorithm label/fact carries it. Alias/shadow/arity, immediate versus
non-adjacent or reassigned local use, nested blocks, same-line identity,
opaque canaries, bounded overflow, malformed fallback, classical review and
JSON/HTML tests bound this slice. Synthetic desired answers and profile
counts are unchanged; rules/matrix version labels advance to 1.23.0/1.30.0.
MAC interface computation and indirect AES remain separate work. See
[ADR 0258](adr/0258-bounded-go-ctr-stream-source-context.md). No Go-wide rate
or enterprise acceptance follows.


## C9F independently reviewed Go source gap repair

The [complete licensed securecookie v1.1.2 source snapshot](../testdata/public_repositories/gorilla-securecookie-v1.1.2/PROVENANCE.md)
contains 14 fixed tracked files. A non-author reviewer froze source-first
answers before opening the original native/non-cgo observations, then approved
their four HMAC/AES constructor findings as true sites with no extras and
identified four missing runtime operation classes. The author had already
seen aggregate reviewer counts before drafting exact source expectations;
that partial-blindness limitation is retained. Review worksheets and reports
remain outside Git.

This bounded C9F slice addresses only direct Go crypto/rand source reads and
`crypto/subtle.ConstantTimeCompare`. Both parser builds now add
`securecookie.go:517` and `:384` to the unchanged four findings, with 14
discovered, eight scanned, five skipped, one unsupported `.editorconfig`,
one analyzed Go manifest, zero failed files/errors and GRAY posture. The two
new findings are source observations, not proof of entropy quality,
authentication success, runtime use or key strength. MAC `Write`/`Sum`, CTR
stream operations, linked IV purpose and indirect AES factory construction
were gaps at the C9F checkpoint; a test-only AES constructor cannot stand in for runtime cipher
use. Native/non-cgo synthetic corpus cases and profile counts are unchanged;
only rules/matrix version labels advance to 1.22.0/1.29.0. See
[ADR 0257](adr/0257-bounded-go-rng-and-subtle-source-evidence.md). One public
library is not a Go-language precision/recall rate or enterprise acceptance.


## B2G6C1 version-varied whole-tree holdout checkpoint

Two fresh public MarkupSafe trees are pinned at exact 2.1.5 and 3.0.4 commits,
including all 55/47 tracked text files, license notices, Python source and C
extension source. They differ in packaging: the earlier release uses
setup/configuration and requirements files; the later release uses
`pyproject.toml` and `uv.lock`. The [blind catalog](../testdata/public_holdouts/markupsafe/catalog.json)
contains only source identities, file modes and test-only hashes. A separate
[author-drafted desired oracle](../internal/scanquality/testdata/markupsafe_holdout_desired.json)
expected no direct cryptographic primitive use before the first scan;
[observations](../internal/scanquality/testdata/markupsafe_holdout_observed.json)
were recorded afterward, not substituted for that oracle.

Both native and non-cgo modes emit zero findings and GRAY status for both
versions. Native scans have zero collection errors, but scan only 29/55 and
24/47 files, with 21/16 unsupported. Non-cgo scans inspect 28/55 and 22/47;
one/two ordinary Python files fail closed with a bounded-source-analysis
error; the precise parser cause is not established by this checkpoint. The later
`pyproject.toml` is analyzed as one manifest, while `uv.lock` is unsupported;
neither establishes installed or runtime use. No version proves which Python
or C implementation actually executes. These correlated
library versions are not representative enterprise applications, a positive
recall test, or an acceptance rate. At this initial checkpoint independent
true-negative adjudication was still pending.
No detector was tuned from this holdout. [ADR 0256](adr/0256-versioned-public-no-crypto-holdout.md)
and the [review packet](SCANNER_ORACLE_REVIEW_PACKET.md) retain the next gate.

The independent source-first Stage 2 decision is now frozen in local restricted
review custody, outside Git. It confirms zero direct *package-runtime* crypto
in both trees and approves 3.0.4's empty whole-tree oracle. It rejects the
literal empty whole-tree oracle for 2.1.5 because release workflow
`.github/workflows/publish.yaml:74` directly computes SHA-256 artifact hashes
for SLSA provenance. The original desired file remains unchanged; a
[separate corrected oracle](../internal/scanquality/testdata/markupsafe_holdout_adjudicated.json)
records this supply-chain integrity site. The non-author reviewer confirmed
that correction in a local 2026-10-06 addendum. Zero observed findings therefore leave one
known workflow-site gap under whole-tree scoring; no runtime crypto miss is
inferred. Delegated external signing and cache-key `hashFiles` are distinct
from direct in-tree crypto. The observed checkpoint now retains the exact
root-relative fallback failures and a fixed bounded-analysis error kind:
`src/markupsafe/__init__.py` in both versions and `tests/conftest.py` in
3.0.4. The exact parser cause is not proven. The 2.1.5
`requirements/*.txt` pins were not analyzed as manifests. Neither these
two related negatives nor this review support general accuracy thresholds.

## B2G6B Python inert-string repair

The B2G6A no-crypto Python application now has **zero findings and GRAY
status** in native and non-cgo modes; the other seven negative applications
remain zero/GRAY. The expected answers were not altered. A separate real
`rsa.generate_private_key(..., key_size=2048)` call still yields one RSA
finding with its requested literal size; quoted 1024-bit migration text and
unique canaries do not enter findings, JSON or HTML. Native f-string expression
calls remain visible; the non-cgo path marks a call-shaped interpolation or
malformed string as failed coverage rather than reporting a complete scan.
Corpus true/false finding counts otherwise remain unchanged in both modes;
detector labels advance to Python native v4/lexical v2 and matrix to 1.28.0.
This is a bounded false-positive repair, not a Python ecosystem precision,
recall or runtime qualification. [Decision](adr/0255-python-inert-string-source-closure.md).

## Historical B2G6A negative-application and review-preparation checkpoint

Eight new two-file, no-crypto application-shaped fixtures cover Python, Go,
Java, JavaScript, TypeScript, C, C++ and C#. Their desired finding sets are
empty, authored separately from mode-specific observed counts. All 16 source
files are scanned with complete coverage; none yields GREEN. Native and non-cgo
results initially agreed: seven applications emitted no findings, while the
Python quoted `rsa.generate_private_key(...)` migration note emitted **one
false RSA finding** and made that otherwise no-crypto application RED. That
historical defect motivated B2G6B; current re-scans are recorded above. It
was never a true positive or an acceptable false-positive rate.

The version-pinned eight-project public-source campaign now has an
observation-blind review manifest generated from the 221 pinned source files
and sixteen preselected call locations. It contains source identities and
locations, but no scanner output, expected answer or approval. A separate
non-author reviewer must inspect the source, adjudicate all selected findings,
extras and negative regions, then record disagreements before looking at the
observed campaign report. `make scanner-campaign-review-packet` and
`make scanner-negative-wave-report` create unique ignored local files under
`pqcscan-output/`; no report or completed reviewer worksheet is published.
These authored synthetic negatives and selected public files are not fresh
statistical holdouts, representative customer applications, or per-language
precision/recall evidence. Full B2G6 and threshold approval remain open.

## OpenSSL RSA source checkpoint: PQC-052C9E

An independently authored C/C++ development fixture has ten exact OpenSSL RSA
source calls across object allocation, algorithm-context creation, key-size
configuration and key-generation requests. Both native and non-cgo modes find
all ten and emit no finding from the macro-shadow and missing-include files.
Four new desired-corpus cases supply three positive locations and one
desired-empty negative. The existing C context case is corrected from generic
RSA use to a role-specific source request. Sample-level matches are not
OpenSSL ecosystem precision, recall or provider qualification.

`RSA_new()` is an empty-object allocation, so it carries UNKNOWN/LOW operation
and no quantum-risk flag. An RSA key-generation request retains quantum RED,
with no actual key bits, estimated strength or runtime success inferred.
Same-line identities, pruned metadata, policy non-approval, malformed/budget
closure and JSON/HTML argument canaries are tested. On unchanged POCO source,
six OpenSSL RSA source roles appear in both modes. Three formerly generic RSA
locations receive exact narrower replacements; five non-cgo exception-message
false positives are removed only after source-backed review. POCO totals are
21 native and 29 fallback versus prior 18/31, with zero collection failures.
The remaining native/fallback gap and conditional build paths remain open.
CryptoDB 1.21.0/matrix 1.27.0/classical 1.19.0/corpus 1.3.3.
[Decision](adr/0254-bounded-openssl-rsa-source-context.md).

## Typed WebCrypto source checkpoint: PQC-052C9D

An independent fresh mini-repository contains HMAC and RSA-OAEP generation,
import, source-operation and negative lookalike calls. JavaScript and TypeScript
produce thirteen separately authored owned findings in both native and non-cgo
modes, including two calls on one line. The negative file produces none. A
separate four-case desired corpus has three expected WebCrypto observations,
three matches, zero extras, one desired-empty negative and correct selected
operation parameters in both modes. These tiny sample ratios are not ecosystem
precision or recall.

Key/data arguments are absent from JSON/HTML canaries. Generation/import
requests do not establish actual key bits, provider, implementation or runtime
success; positive organization-policy requirements stay UNKNOWN. Declared
SHA-1 HMAC import is classical YELLOW review; RSA-OAEP source requests retain
quantum RED. Pruned metadata repeats the same classical and typed-parameter
interpretation. The unchanged eight-project campaign conserves its prior
observations in both modes; added reserved-source WebCrypto candidates have no
independent correctness judgment. CryptoDB 1.20.0/matrix 1.26.0/classical
1.18.0/corpus 1.3.2. [Decision](adr/0253-bounded-webcrypto-source-evidence.md).

## JavaScript JWT source checkpoint: PQC-052C9C

The independently authored `javascript-jwt/Requests.js` has eighteen requests,
covering explicit HS/RS/PS/ES/none, dynamic and duplicate/spread headers, header
precedence, verification allowlists, streaming factories, omitted defaults,
invalid arity and separate same-line calls. All eighteen match in native and
non-cgo modes: classical two RED/sixteen GRAY, quantum six RED/twelve GRAY; overall
assessment RED. No key size, curve, tag or strength is inferred. Factories and
unknown selectors cannot become GREEN or satisfy actual-property policy checks.

The pinned JSONWebtoken campaign now has three owned source calls in both modes:
sign.js:232/246 and verify.js:165. Dynamic selectors there remain unknown. Five
old fallback declaration findings are explicitly rejected against exact source
anchors; the frozen historical campaign is not rewritten. The small desired corpus
advances to 1.3.1 to name the typed JWT rule, while two desired-empty JS fallback
false positives disappear. Corpus sample precision is not ecosystem accuracy.
CryptoDB 1.19.0/matrix 1.25.0/classical 1.17.0; new JWT v4/JS lexical v4, other
native JS v3 and TypeScript legacy unchanged. [Decision](adr/0252-bounded-javascript-jwt-source-evidence.md).

## Java generic KDF/hash factory checkpoint: PQC-052C9B

The separate 18-call synthetic Java fixture expects eight classical RED, one
YELLOW and nine GRAY findings in native and non-cgo modes. MD5/SHA-1, ARCFOUR/RC4,
DES/TDEA and legacy PBE selections keep their classical failure; PBKDF2/HMAC-SHA1
is YELLOW for legacy/policy review; SHA-2 and AES factories, other modern PBE/PBKDF2,
and unsupported/dynamic selectors remain review/GRAY. No factory proves hashing, KDF
execution, provider implementation, salt/iterations, output size or key strength.
Unknown selector literals never enter facts/reports. The report-level assessment
is RED where a weak selection is present, while quantum readiness remains GRAY;
neither dimension becomes GREEN.

The pinned Spring Security selection rises from one to six findings in both modes,
without failed files or collection errors. Five added locations are
CipherUtils.java:59, Digester.java:66, LdapShaPasswordEncoder.java:113, and
Pbkdf2PasswordEncoder.java:174/228. `MessageDigest("SHA")` is recognized as the
common SHA-1 selector; dynamic factory parameters remain unresolved. These are
sample/source observations, not runtime evidence, full Java accuracy or ecosystem
qualification. Java v5 labels only the new hash/KDF rules; existing Java rules
remain v4. CryptoDB 1.18.0, matrix 1.24.0 and classical profile 1.16.0; schemas,
source version, dependencies and old reports are unchanged. See
[ADR 0251](adr/0251-java-kdf-hash-factory-evidence.md).

## Go RSA signature checkpoint: PQC-052C9A

The pinned JWT-Go source selection now has six findings rather than two: four
previously missing RSA signature sites at rsa.go:65/88 and rsa_pss.go:103/127,
plus the two prior observations. Both modes match these source sites with unknown
dynamic hash/options/key details; counts are not independent accuracy. The eleven-
case synthetic fixture expects classical four RED/two YELLOW/five GRAY, zero key
strength and per-call/pruned-role conservation. Frozen snapshots and desired
source answers remain unchanged; version metadata advances only. Wider Go receiver/
alias/dataflow/runtime qualification remains open. [ADR 0250](adr/0250-go-rsa-signature-source-evidence.md).

## Receiver checkpoint: PQC-052C8C4C

Six desired nullable/local/conditional/forgiving/bare-field/qualified-field source
calls were absent in both v8 modes; the unchanged authored cases now pass, plus
a forward field declaration. The seven-finding `dotnet-receiver` fixture remains
all GRAY, with two factories, one ordinary nullable call, one conditional call,
two field calls and one injected-field candidate. State/shadow/escape/class/budget
tests preserve uncertainty and private arguments. Nine Otp.NET sites and sixteen
ASP.NET findings remain; this is bounded sample evidence, not qualified accuracy.
UserManager.cs now has an explicit semantic-method-budget coverage failure; its
two safe prior observations remain, so conservation does not hide the limit.
See [ADR 0249](adr/0249-bounded-csharp-receiver-context.md).

## Same-file using checkpoint: PQC-052C8C4B

The four-call `testdata/repositories/dotnet-using` fixture expects classical two
RED/two GRAY: global-alias SHA-256, RSA-1024 request, HMAC-MD5 factory and an
unresolved sibling-scope hash candidate. Ownership and known weak verdicts survive
safe metadata handling; no cross-file import is inferred. Existing nine Otp.NET
sites and sixteen ASP.NET findings remain in both modes. Quality baseline changes
are collector/version metadata only, not desired answers. [ADR 0248](adr/0248-bounded-csharp-using-scope.md).

## Declared framework checkpoint: PQC-052C8C4A

The unchanged Otp.NET snapshot retains all nine source findings and now adds
three non-crypto context records: SDK imports unresolved, net45 and netstandard1.3
declarations. Its two prior source-file CBOM entries remain; five total inventory
records do not mean five algorithms or better ecosystem accuracy. Desired source
oracles remain unchanged; quality baseline metadata advances only matrix 1.20.0.
The synthetic `testdata/repositories/dotnet-framework` shows conditional/multi/
expression/import context without building or approving it. Test
`make test-scanner-quality`; [limits](adr/0247-declared-dotnet-framework-context.md).

## Static MAC/hash and SHA-3 checkpoint: PQC-052C8C3

Thirteen synthetic source calls expect classical 3 RED/1 YELLOW/9 GRAY, with no
key/tag/strength inference. Selected aliases/qualified names and static shapes,
unsupported/unowned candidates, shadows/inert strings, separate same-line calls,
nested/private-argument isolation and metadata conservation are tested in both modes.
Both modes retain all nine Otp.NET sites and sixteen ASP.NET findings. The exact
SHA-1 TryHashData site at ASP.NET Rfc6238AuthenticationService.cs:52 changes from
generic hmac to dedicated static MAC with preserved review and unknown parameters;
the frozen baseline/oracles remain unchanged. C8C4 and independent qualification
remain open; [ADR 0246](adr/0246-csharp-static-mac-and-sha3-inventory.md).

## Previous construction checkpoint: PQC-052C8C2

Twelve synthetic source calls independently exercise factories, explicit RSA
generation requests, weak/invalid literals and operations sharing their line.
Classical counts: four RED/eight GRAY; no actual strength is inferred. Parameters
are source configuration only for factory/request uses, cannot approve actual
parameter requirements, and do not enter current C# dashboard actual-number arrays.
The report visibly qualifies requested fields. Both modes retain all nine Otp.NET
sites, sixteen ASP.NET findings and prior campaign tuples. No desired corpus was
rewritten to fit output; wider type/build/framework/customer qualification remains
open. See [ADR 0245](adr/0245-csharp-construction-and-request-semantics.md).

## Previous direct .NET PBKDF2 checkpoint: PQC-052C8C1

Both modes add four previously missed ASP.NET calls at PasswordHasher.cs
123/146/240/279. Constants/wrappers/fields remain unresolved, so count/digest stay
unknown and policy GRAY. The selection grows twelve→sixteen findings; all nine
Otp.NET sites and prior guarded tuples remain. This is discovery evidence, not
precision/recall or independent qualification.

Separate synthetic expectations cover literal floor failures, review/unknowns,
both framework overload layouts, all-named arguments, aliases/qualified names,
shadow/ambiguous/inert input, multiple identical/distinct calls on one line,
nested argument isolation and JSON/HTML/metadata-only conservation. The manual
fixture `testdata/repositories/dotnet-pbkdf2` expects seven findings: classical
four RED, two YELLOW and one GRAY. Output lengths never imply actual strength.
See [ADR 0244](adr/0244-csharp-direct-pbkdf2-inventory.md).

## Previous C# hash/RNG checkpoint: PQC-052C8B

Both modes now represent all nine unchanged authored Otp.NET API sites: three
HMAC constructors, one HMAC computation, three SHA factories, RNG construction
and buffer generation. Constructors/factories stay UNKNOWN/LOW operation;
implemented RNG/entropy, key/tag/strength, wrappers and byte requests remain unknown.
No oracle/source edits manufacture this result. PQC stays GRAY for incomplete
.sln scope; classical/standards become RED for the newly visible SHA-1 hash factory.

The prior native/fallback broad tuples remain guarded. ASP.NET reserved-source
observations grow six→twelve (six RNG additions); other project counts remain
unchanged. This is sample/conservation evidence, not per-language recall.
Rules 1.11.0/matrix 1.16.0/classical 1.9.0/C# v4 version interpretation. Closed
selectors and weak co-location labels survive metadata-only pruning; fixed facts
exclude buffer/key arguments and prevent hash/HMAC/RNG confusion. See
[ADR 0243](adr/0243-csharp-hash-rng-inventory.md). C8C/independent qualification remain open.

## C# HMAC checkpoint: PQC-052C8A

The unchanged nine-site Otp.NET oracle now matches three constructor locations
and one typed-local computation at InMemoryKey.cs:107 in both modes. Construction
operation is UNKNOWN/LOW, not HIGH message-authentication; the generic computation
retains unknown digest/key/tag/strength. Five hash/RNG sites remain unrepresented.
No source oracle was regenerated to agree with output. Existing incomplete .sln
scope keeps PQC/standards GRAY; classical SHA-1 review remains YELLOW.

Rules 1.10.0, matrix 1.15.0, classical 1.8.0 and C# wrappers v3 identify changed
interpretation. Closed key-free HMAC facts, uncertainty candidates, weak-factory
preservation, same-line isolation and adversarial receiver/namespace/scope/arity
tests exercise both modes. The 39-case desired corpus is unchanged; its observed
baselines change only version metadata and C# detector labels. Frozen 39-native/
68-fallback broad-campaign tuples prevent silent removal (not false-positive
approval). See [ADR 0242](adr/0242-csharp-hmac-inventory-and-operation-boundaries.md).

## Broad public discovery checkpoint: PQC-052B2G5

Eight additional pinned production-source selections span all current languages:
221 source files plus eight licenses, 1,248,773 bytes. Native counts are
3/2/1/0/3/6/18/6 (Python/Go/Java/JS/TS/C/C++/C#); fallback counts are
3/2/1/5/14/6/31/6. All finish without collection failures and repeat observations.
Six of sixteen pre-authored API locations have findings; ten do not. These are
location probes, not complete algorithm/operation oracles or ecosystem rates.
Scope markers keep the unassessed upstream remainder explicit/non-GREEN. Two
selections are reserved from tuning; independent adjudication and negative/application
waves remain open. Desired corpus, detectors/rules/policies and matrix 1.14.0
are unchanged. See [campaign and gaps](SCANNER_CAMPAIGN.md) / ADR 0241. Run
`make test-scanner-campaign` or `make scanner-campaign-report`; ordinary quality
regression also includes this offline campaign.

## Current C#/.NET whole-repository checkpoint: PQC-052B2G4

The unchanged [Otp.NET v1.2.0 specimen](../testdata/public_repositories/kspearrin-otp-net-v1.2.0/PROVENANCE.md)
contains all sixteen tracked text files at one pinned commit (66,261 bytes).
Project/per-file MIT and Base32's separately credited CC BY-SA origin are retained;
this is not an MIT-only assertion or a recommended production dependency.
No key container exists: the project signing-key reference is never resolved.
No package restoration, build, target execution or network-time code runs.

[Desired source anchors](../internal/scanquality/testdata/dotnet_otp_desired.json)
were authored before scanner output: three HMAC constructors, one HMAC operation,
three unreferenced private hash factories, and cryptographic RNG construction/use.
Two wrapper links and mode-selected byte requests 32/64/20 are separate contexts,
not additional primitives or actual key/entropy proof. Generic Random is used for
best-effort overwrite, not established key generation. Its clearing guarantees,
unreferenced helper purpose and memory-protection comments require independent
review rather than inferred favorable security treatment.

Both modes observe exactly **three HMAC constructors** at InMemoryKey.cs
127/130/133, with correct SHA-256/SHA-512/SHA-1 identifiers and **zero sample extras**.
The other **six direct API observations remain unrepresented**. Constructor output
currently overstates operation as HIGH message-authentication rather than
factory/unknown: the regression pins this defect, not its acceptability.
All key sizes, strengths and tags remain unknown; wrappers and byte mappings
are untraced. These are author-reviewed sample counts, not .NET precision/recall
or ecosystem approval.

Coverage is 16 discovered/12 scanned/three skipped (two intentional)/one unsupported
`.sln`; one manifest is analyzed, no collection error, one source-file HMAC CBOM
record and no crypto dependency declaration. Overall/PQC/standards are GRAY;
classical is YELLOW for SHA-1 MAC review. Matrix 1.14.0 adds this evidence only;
runtime detectors/rules/policy/report schemas and the 39-case desired corpus are
unchanged. See [ADR 0240](adr/0240-dotnet-whole-repository-evidence.md).

Verify with `make test-scanner-quality`. For a readable report after `make build`:

```bash
./bin/pqcscan scan --asset-id dotnet-otp-b2g4 --output /tmp/pqc-dotnet-b2g4 testdata/public_repositories/kspearrin-otp-net-v1.2.0/repo
```

Use a fresh output directory. Expect three findings, no invented key size/strength,
GRAY readiness/standards and YELLOW classical review. Next **PQC-052C8A** repairs
factory context and bounded HMAC receivers; C8B addresses hash/crypto-RNG inventory.
Current/customer frameworks, broader wrappers and non-author review remain open.

## Historical Java/JCA configuration checkpoint: PQC-052C7B

The unchanged Java OTP oracle still matches six locations, zero sample extras,
four source-file CBOM records and incomplete all-GRAY posture in both modes.
Its benchmark now exposes an explicit **requested 512 bits**. Its cross-class
algorithm getter and computed `getMacLength() * 8` remain unknown. No strength,
entropy, successful generation or actual runtime operation is inferred.

Selected final String/int configuration and pure private static zero/one-argument
wrappers resolve under bounded type/name/write/scope checks. A uniquely typed
same-method receiver may expose one unconditional init request before generation.
Reassignment, shadows, aliases/escape, conditional/duplicate init, ill-typed or
ambiguous wrappers, octal/computed values and unsupported source budgets close
inference. Native and fallback share the reader; inferred facts are MEDIUM
confidence, not a measured probability. Public algorithm selectors retain factory
context; obsolete selections are classical RED and SHA-1 MAC selection requires
YELLOW review. No factory gives PQC GREEN or minimum-actual-key policy PASS.
Java text blocks are opaque to calls/imports/constants. Co-located bad selections
preserve RED without mixing scalar parameters across separate factory uses.

The original synthetic [configuration demonstration](../testdata/repositories/java-factory-configuration/FactoryConfiguration.java)
has five separately asserted sites: AES/requested 256 through pure helpers,
HMAC-MD5 and DES configuration, HmacSHA512 with unknown computed size, and a
dynamic MAC with unknown algorithm. It is non-deployable read-only test data.
Both weak configurations are flagged; neither hash suffix nor output length
creates a key size. Java v4/rules 1.9.0/matrix 1.13.0/classical 1.7.0 identify this
interpretation; the existing 39-case desired corpus and report schema are unchanged.

Run `make test-scanner-quality`. For a readable demonstration after `make build`:

```bash
./bin/pqcscan scan --asset-id java-configuration-demo --output /tmp/pqc-java-configuration-demo testdata/repositories/java-factory-configuration
```

Choose a fresh output directory. Expect five findings, PQC GRAY, classical/overall
RED, requested 256 bits on the AES factory and no strength estimate. The separate
pinned public fixture remains six findings/all-GRAY and shows requested 512 bits.
The HTML label is explicitly **Requested key size (configuration only)**; the
no-egress Chrome harness checks parity, qualification, mobile and print behavior.
Neither sample qualifies Java ecosystems. See [ADR 0239](adr/0239-bounded-java-factory-configuration.md).
Broader C7C remains tracked; next scanner corpus slice is **PQC-052B2G4** for C#/.NET.

## Historical Java/JCA factory checkpoint: PQC-052C7A

Both parser modes now match **all six unchanged authored Java OTP sites**: four
unresolved MAC and two symmetric-key factories, **zero extras in this sample**,
four source-file CBOM entries and zero recognized library declarations. A factory
or availability probe is not proof of runtime use. Algorithm, configured/generated
key size and strength remain unknown; all posture dimensions stay GRAY. Exact
coverage remains 21 discovered/14 scanned/four skipped/three unsupported.

Facts contain only the reviewed callee and fixed unresolved/factory markers.
Native/fallback tests deny wrong/duplicate imports, local/value/type-parameter/root
shadows and inert text, and exercise defensive facts, same-line isolation,
JSON/HTML canary absence and failed coverage on unsafe syntax/budget. Selected
literal HMAC forms still produce the specific HMAC finding, without a generic
duplicate. Java v3, rules 1.8.0, matrix 1.12.0 and classical profile 1.6.0 version
the interpretation; the 39-case desired corpus and report schema are unchanged.

Run `make test-scanner-quality`. To inspect a real report after `make build`:

```bash
./bin/pqcscan scan --output /tmp/pqc-java-c7a-report testdata/public_repositories/jchambers-java-otp-1.0.0/repo
```

Use a fresh output directory. Expect six neutral findings, four source-file CBOM
entries and GRAY, not algorithm/key-strength approval. Next **PQC-052C7B** traces
reviewed local constants/wrappers/configuration; the benchmark's literal 512-bit
anchor and the example's computed size remain separate. Independent adjudication
and representative ecosystem acceptance are still open. See [ADR 0238](adr/0238-neutral-java-jca-factory-inventory.md).

## Historical Java/JCA whole-repository checkpoint: PQC-052B2G3

The unchanged [Java OTP 1.0.0 snapshot](../testdata/public_repositories/jchambers-java-otp-1.0.0/PROVENANCE.md) contains all 21 tracked MIT-licensed text files at one pinned commit. Before scanning, [the separate desired oracle](../internal/scanquality/testdata/java_otp_desired.json) names **four `Mac.getInstance` sites and two `KeyGenerator.getInstance` sites**. Library construction/provisioning, an example, a test-availability probe and a benchmark retain distinct source roles. These are desired unresolved JCA factory observations; they are not presumed HMAC algorithms or proof of runtime use.

Both native and non-cgo scans emit **zero normalized findings and zero recognized crypto-library declarations**, leaving **six factory/probe observations unrepresented**. A literal `keyGenerator.init(512)` configuration is authored separately from the example's computed `getMacLength() * 8`, which remains unknown. No digest suffix, OTP digit count or public RFC test vector establishes a generated-key property. These gaps are visible acceptance work, not an approved zero-finding accuracy result.

Coverage discovers 21 files, scans 14, skips four (three intentionally ignored), analyzes one Maven manifest and leaves `.cmd`, `.html` and the extensionless wrapper unsupported. All posture dimensions remain GRAY. Documentation snippets in `overview.html`, local wrappers, `doFinal`/`generateKey`, constants, test-only treatment and Maven build selection remain review questions. No target source, Maven wrapper, workflow, benchmark or dependency runs. Matrix 1.11.0 records the limitation; CryptoDB, policy, detector behavior and the 39-case corpus/report schema are unchanged. See [ADR 0237](adr/0237-java-jca-whole-repository-evidence.md) and [the unapproved review packet](SCANNER_ORACLE_REVIEW_PACKET.md).

Run `make test-scanner-quality` for both-mode checkpoints. For a focused readable result, run `go test ./internal/scanquality -run TestPinnedWholeJavaOTPRepository -v` with the workspace Go cache used by Make. A manual `pqcscan scan` of the fixture produces a GRAY report with no findings; that absence is the measured inventory gap. Next `PQC-052C7A` must capture neutral unresolved MAC/symmetric-key factory evidence, followed by C7B configuration tracing. One small library cannot establish Java ecosystem rates or independent approval.

## Current local-module HMAC checkpoint: PQC-052C6B

Both native and non-cgo scans of the unchanged pinned `browserify/createHmac` repository now match all **five authored sites** at `browser.js` 56/59/61 and test-only `test.js` 16/33, with **zero extra HMAC findings in this sample**. The repository scanner builds a bounded snapshot only from admitted regular JavaScript files and resolves selected static local imports/exports without executing target code or opening additional files. Line 59 carries digest MD5 within a message-authentication finding; the existing enforced HMAC policy produces classical RED. The two dynamic test-loop consumers remain unknown-hash HMAC candidates, because a caller's requested algorithm does not prove a factory's selection. All module candidates are MEDIUM confidence. `.npmignore` remains unsupported and PQC stays GRAY.

Snapshot limits are 256 files/8 MiB/262,144 aggregate tokens, with 65,536 tokens, 64 bindings/functions, 1,024 HMAC calls and 16-KiB function/call bodies per file, plus four bounded resolution steps. Overflow, invalid source, source changes and JavaScript symlinks lower coverage. Missing/excluded/ambiguous modules, tested shadows/reassignments, conflicting exports and cycles cannot grant inferred facts. Unsupported module forms and arbitrary dataflow remain unknown. This is an author-reviewed sample checkpoint, not independent approval, installed/runtime proof or a JavaScript ecosystem accuracy rate. See [ADR 0236](adr/0236-bounded-javascript-local-module-hmac-resolution.md), [matrix 1.10.0](SCANNER_SUPPORT_MATRIX.md) and [the unapproved oracle packet](SCANNER_ORACLE_REVIEW_PACKET.md). Next executable representative-evidence work is `PQC-052B2G3`.

To verify locally, run `make test-scanner-quality`. To inspect the public sample manually, build with `make build`, then run `./bin/pqcscan scan --output /tmp/pqc-hmac-c6b testdata/public_repositories/browserify-create-hmac-v1.1.7/repo` using a new output directory. Expect five HMAC findings, PQC GRAY, classical/standards RED, and the MD5 digest at `browser.js` 59. Historical reports remain unchanged.

## Historical JavaScript HMAC repair checkpoint: PQC-052C6A

The unchanged pinned ten-file `browserify/createHmac` sample now produces the same bounded result in both parser modes: **two HMAC findings** at `browser.js` lines 56 and 61, both among the five author-reviewed desired sites; **zero extra HMAC findings** and **three remaining misses**. The missing sites are the `Legacy(md5, key)` cross-file constructor at `browser.js` 59 and test-only local-wrapper calls at `test.js` 16/33. Same-file HMAC-pad evidence and exact Node-crypto imports are admitted as call facts; raw line keywords, declarations, comments and test labels are not. Facts never include the key argument. This does not establish correct HMAC hash/key semantics, runtime liveness, independent oracle approval or JavaScript ecosystem accuracy. Incomplete `.npmignore` coverage keeps PQC GRAY in both modes. See [ADR 0235](adr/0235-bounded-javascript-hmac-call-attribution.md), [support matrix 1.9.0](SCANNER_SUPPORT_MATRIX.md) and `PQC-052C6B` for cross-file work.

## Historical second-ecosystem whole-repository checkpoint: PQC-052B2G2A

The second unchanged whole tracked public candidate is [browserify/createHmac v1.1.7](../testdata/public_repositories/browserify-create-hmac-v1.1.7/PROVENANCE.md): ten MIT-licensed text files at one pinned commit. The author-reviewed desired `hmac` oracle has three library-implementation constructors (`browser.js` 56/59/61) and two separately labelled test-only wrapper calls (`test.js` 16/33). The **native JavaScript parser observes zero**: five misses. The **non-cgo lexical fallback observes 12**: four desired matches, eight extra findings from declarations/test labels or iteration, and one miss at the MD5-backed constructor. These are case-level counts, not JavaScript ecosystem rates; the two test-only sites and HMAC-MD5 purpose remain independent-review questions. `.npmignore` is unsupported, so both modes retain incomplete coverage and PQC GRAY despite their different finding counts. No target script, package manager or dependency executes. The existing 39-case JSON corpus, seven synthetic repositories, CryptoDB and policy remain unchanged. See [ADR 0234](adr/0234-javascript-hmac-whole-repository-evidence.md) and the [unapproved reviewer packet](SCANNER_ORACLE_REVIEW_PACKET.md).

This earlier result motivated bounded `PQC-052C6` detector work; it did not justify changing desired answers to match either scanner mode. Non-author adjudication (`PQC-052B2G2B`), more representative repositories and per-cell thresholds remain open.

## Historical first whole-public-repository candidate: PQC-052B2G1

The first unchanged whole tracked public repository is [google/uuid v1.6.0](../testdata/public_repositories/google-uuid-v1.6.0/PROVENANCE.md): 31 BSD-licensed files at one pinned commit, stored under top-level `testdata/`, with a bounded test-only snapshot identity. The real engine detects the two author-reviewed **direct primitive** calls `md5.New()` and `sha1.New()` in `hash.go` (lines 50/58) in native and non-cgo modes, with no additional observed findings. This is a case checkpoint, not a measured Go ecosystem accuracy rate. `uuid_test.go`'s wrapper calls and `uuid.go`'s `crypto/rand.Reader` assignments are explicitly unadjudicated inventory questions, not silently scored as successes or misses. The deterministic report is PQC GRAY and classical/standards RED; the sample's two unsupported extensionless files make coverage incomplete. Whether name-based UUID hashing is a non-security context remains a policy-review question, not an automatic downgrade or endorsement of MD5/SHA-1. No source is executed, imported or fetched by the test, and the upstream license is retained. See [ADR 0233](adr/0233-pinned-whole-public-repository-candidate.md) and the [unapproved reviewer packet](SCANNER_ORACLE_REVIEW_PACKET.md).

One small public module does **not** satisfy representative enterprise corpus breadth, independent oracle review, purpose adjudication or per-cell acceptance thresholds. `PQC-052B2G2` remains open.

## Historical variant and resource checkpoint: PQC-052B2F

Seven original synthetic multi-file repositories now run through the default engine in native and non-cgo modes, separately from the unchanged **39-case JSON corpus**. The two new cases add three exact Go RSA sites (2048/3072/4096 bits) across Linux/Windows build-tagged and generated files, plus two exact Node RSA sites (3072-bit compact one-line and 2048-bit expanded). All five new expected findings and five key-size checks match in both modes, with zero observed extra findings **in these small cases**. Scope measurement finds four Go fixture files in traversed scope, scans three, and intentionally ignores one README; vendor, `dist` and `build` trees are not traversed. Excluded files are not counted as semantic true negatives. Both build-tagged variants are inventoried, not selected or executed.

Real-engine resource scenarios use test-owned sparse files: one source just over the 2-MiB per-file limit fails with no finding, and 25 opaque 2-MiB `.p12` markers exactly fill the 50-MiB aggregate budget while one further byte fails coverage. The opaque files are never opened or decrypted; repeated scans retain marker order and bounds. Both failures prevent GREEN. A pre-cancelled repository scan previously admitted an opaque marker; ADR 0232 adds checks before root/walk entry and during source reads. Direct cancellation now records one failed-coverage error and clears partial markers, while a cancelled engine invocation emits no report. The reviewer-ready [oracle packet](SCANNER_ORACLE_REVIEW_PACKET.md) is **unapproved**; no independent reviewer, approved representative corpus, per-profile threshold, enterprise-scale benchmark or production qualification is claimed.

## Current attribution checkpoint: PQC-052C4

Java and C#/.NET native and non-cgo repository-shaped scenarios now match their authored positive/negative oracles: one JCA RSA and one Maven declaration; two .NET RSA/AES-GCM sites, one GCM parameter and one NuGet declaration; **zero false positives in these two tiny fixtures**. The previous local `KeyPairGenerator`/`RSA` class and fallback descriptive-string observations were removed by bounded call attribution, not by changing desired findings. An exact Java import or fully qualified call is required for the listed JCA/JCE simple receivers; wrong/ambiguous imports, local same-named types and unrelated C# aliases do not establish framework use. Fully qualified framework calls on the same line remain visible. When both native and lexical Java/.NET parsing fail, raw-pattern fallback now produces no findings, one classified file failure and non-GREEN incomplete coverage. Matrix 1.8.0 and v2 Java/.NET detector labels identify the changed scan interpretation; the 39-case JSON corpus and CryptoDB 1.7.0 are unchanged. Historical reports are not rewritten.

Native/non-cgo synthetic checks and a few adversarial import/alias/string cases do **not** establish full Java or .NET accuracy, wildcard/global using resolution, generated/build-selected code, reflection, runtime provider use or production qualification. See [ADR 0231](adr/0231-bounded-java-dotnet-attribution.md). Representative repositories, independent oracle review and approved per-cell thresholds remain open.

Java lexical multiline calls now produce one admitted call finding without a second literal-argument location. The old grouped duplicate was not an independent crypto use. PR #195's first CI run exposed the stale test expectation; native and non-cgo repository suites pass after the expectation was corrected, while fresh remote CI remains the merge gate.

## Historical repository-shaped checkpoint: PQC-052B2E

Five original synthetic multi-file repositories now exercise Go, Python, JavaScript, Java/JCA with Maven, and C#/.NET with NuGet through the default engine in both parser modes. This is **separate from the unchanged 39-case JSON corpus**. The two added repositories each contain real crypto calls, an inert descriptive string, a same-named local type, and one direct library declaration. NuGet is now admitted to the test oracle's exact-record vocabulary; the production manifest collector was not changed. Java has one expected RSA site and one exact Maven declaration; .NET has expected RSA and AES-GCM sites, one correct GCM parameter, and one exact NuGet declaration.

The same-named local Java `KeyPairGenerator` and .NET `RSA` calls each produce one **false positive** in native and non-cgo modes. Non-cgo .NET produces one additional false positive in a descriptive string. The desired zero-finding oracles for those files have **not** been changed to agree with the scanner. Mode-specific checkpoints and exact false-positive file checks preserve the defects for `PQC-052C4` type-attribution work. The pre-existing cross-module Python 3072-bit parameter miss also remains. Five small synthetic repositories, even with passing regression checks, do not establish per-ecosystem accuracy, independent review, approved thresholds, or production qualification.

## Historical checkpoint: PQC-052C2B

Native Python v3/matrix 1.4.0 traces the supported one-hop local wrapper's literal key size without changing the desired corpus oracle. The native Python sample now matches all five expected findings and all six parameter checks. Non-cgo remains four findings, one miss and three parameter checks; the separate cross-file wrapper still has no inferred size. Corpus stays 1.3.0 (39 cases).

Traces require a single plain local wrapper and a single literal caller. Positive positional/keyword/module-alias/direct-import cases and negative mutation, competing-call, alias, decorator, async, recursive/nested/conditional caller, expression, default, splat and dynamic-namespace cases are exercised. `parameter-provenance` and caller-line facts distinguish a local trace from a primitive literal. Classical profile 1.4.0 retains review for adequate traced sizes because unseen external callers are not covered; weak observed sizes remain RED. See [ADR 0215](adr/0215-bounded-python-local-wrappers.md). This is bounded local evidence, not whole-program or production qualification.

## Historical checkpoint: PQC-052C2A

An EC engine regression also closes a pre-existing inference from the catalog's generic family label to X25519. Missing curve evidence now stays unknown; actual curve evidence remains evaluated. This applies to generic ECC observations beyond the new Python alias path.

Native Python v2/matrix 1.3.0 recognizes bounded direct RSA/EC function imports and aliases, with conservative binding checks and rule-specific numeric facts. Classical profile 1.3.0 prevents the public exponent from masquerading as an unknown Python RSA key size. CryptoDB 1.6.0 and the desired corpus 1.3.0 remain unchanged.

The native Python sample now detects all five expected findings (zero misses/false positives) and passes five of six parameter checks. The fallback remains four detections, one miss and three of six parameter checks. Wrapper propagation is still unresolved. These small samples are not ecosystem qualification. Additional engine scenarios require unknown/nested/string/same-line sizes to remain unassessed rather than acquire numeric assurance. See [ADR 0214](adr/0214-python-direct-function-imports.md).

## Historical checkpoint: PQC-052C1B

CryptoDB **1.6.0**, go-ast-v3, matrix **1.2.0**, corpus **1.3.0** retain AES-block/GCM-constructor uncertainty rather than claiming AES-GCM. The existing AES sample now expects one `aes-block` observation: generic AES was explicitly outside the old oracle vocabulary. No desired GCM use has been relabelled as correct. Both build modes match ten Go observations with zero sample false positives/misses; this small sample is not ecosystem accuracy. Python gaps remain.

Eight separate engine scenarios prove GRAY for unknown mode/block, conservative coexistence without dataflow inference, aliases, package lookalikes, shadowing and malformed fallback. A short GCM tag still receives RED classical security while PQC stays GRAY. The 39-case JSON corpus count stays unchanged; integration scenarios are not added to its denominators. See [ADR 0213](adr/0213-conservative-aes-gcm-construction-evidence.md).

## Historical checkpoint: PQC-052C1A

`go-ast-v2` fixes two measured Go attribution errors: unrelated-package RSA and ECDSA-as-DSA. Matrix version is 1.1.0; corpus remains 1.2.1 (39 cases). In both parser build modes the Go sample has nine true positives, one false positive and no misses: precision 0.9, recall 1. These are small-sample results, not ecosystem accuracy. The remaining false positive is AES-constructor/GCM confusion, deferred explicitly to C1B. Python and malformed-Go fallback limitations remain.

New tests cover exact imports, aliases, package lookalikes, local/parameter shadowing, duplicate aliases, descriptive strings, genuine DSA, same-line parameter contamination, defensive fact copies and malformed-source provenance. An engine integration test requires the genuine 3072-bit RSA call to exclude a same-line unrelated 1024-bit call. Findings/evidence and therefore historical comparisons may change on re-scan; original reports are not rewritten. See [ADR 0212](adr/0212-go-primitive-attribution.md).

## Historical checkpoint: PQC-052B2D

Three original synthetic repository-shaped fixtures first ran through the real default engine in `TestRepositoryShapedGroundTruth`; PQC-052B2E later added two more. They are deliberately small, not approved representative enterprise repositories. Desired findings/parameters and measured checkpoints are separate fields in `internal/scanquality/testdata/repositories.json`.

| Fixture | Measured result | Limit demonstrated |
| --- | --- | --- |
| Go: two source files, module declaration, excluded vendor file | Two RSA sites, both key sizes correct, one declaration | Same rule/line in different files remains distinct; excluded vendor content is scope exclusion, not semantic detection success |
| Python: caller, wrapper module, requirements | One RSA site, one declaration; key-size check remains missing | Cross-module propagation of the caller's 3072-bit argument is not implemented |
| JavaScript: nested source, comments, npm declarations | One RSA site/size, two scoped declarations | Comments and dependency declarations do not create additional primitive sites |

These three integration scenarios run in native and non-cgo modes with `make test-scanner-quality`, alongside the seven transport scenarios. They are not added to the 39-case JSON corpus denominators. No target is compiled, imported, installed or executed. Fixture paths are validated, case-fold duplicates and traversal rejected, total/file/count sizes bounded, and only test-owned temporary directories are written. Unexpected findings/declarations cannot disappear through per-file grouping. Runtime detector behavior and the JSON measurement schema are unchanged.

Independent review, approved representative repositories and per-profile acceptance thresholds remain open. The existing measurement foundation now gives reproducible cases for **PQC-052C1**, Go attribution fixes, without waiting to complete every B2 qualification activity.

## Historical checkpoint: PQC-052B2C

Corpus **1.2.1**, measurement schema **1.2.0**, remains 39 cases. [ADR 0211](adr/0211-manifest-semantics-and-transport-ground-truth.md) resolves B2B's metadata questions: retain Python's `==` constraint in the expected record (oracle correction), and use Maven's default `compile` scope (collector fix). Both build modes now match all five manifest records. The original 33 cases, including known detector defects, are unchanged. Earlier B2B/B2A results below are historical.

Seven separate integration scenarios now exercise public RSA-1024/RSA-2048/P-256 certificates and TLS 1.3 classical/hybrid/wrong-trust/wrong-name cases through actual collectors and the engine. The test server uses in-memory pipes, not external sockets; no private keys are serialized or saved. These checks run with `make test-scanner-quality` but are not included in JSON precision/recall denominators. They are bounded local evidence, not representative certificate/TLS accuracy measurements or production qualification.

## Historical checkpoint: PQC-052B2B

Corpus/report **1.2.0** contains **39 cases**: the previous 33 plus six original manifest cases. [ADR 0210](adr/0210-manifest-quality-measurements.md) defines separate declaration scoring. The earlier B1/B2A figures below are historical checkpoints, not current totals.

Both build modes find five expected dependency names and reject the two lookalike/comment negatives. Only three of five records exactly match the draft version/scope expectations: Python preserves `==45.0.0` versus `45.0.0`; Maven returns normalized `runtime` versus draft `compile`. These differences await semantic/independent review; do not call them two missing libraries. No scanner behavior was changed, and all earlier 33 results remain unchanged.

`declarations` metrics are separate from rule findings: exact name/version/ecosystem/scope/path/type matching, one-use observations and no inferred algorithm list. An unmatched record contributes one false-positive record; an unmatched expectation contributes one false-negative record. Ratios therefore measure exact-record agreement, not library-name detection. No declaration expectations means the section is absent, not an invented perfect score; explicit zero-example denominators are null.

These six manifest-only scans have zero collection errors but incomplete source coverage. They contain declarations, not analyzed application source; the engine's existing fail-closed coverage logic is preserved. This slice does not establish dependency resolution, installed versions, transitive reachability, active algorithm use, policy compliance or production qualification.

PQC-052B2A, corpus 1.1.0; 2026-09-22. The corpus contains 31 original synthetic cases and two licensed, version-pinned Go public examples. Expectations remain author-reviewed. Independent review, representative whole repositories and production-representative qualification remain outstanding.

## Public-example extension (B2A)

The unchanged Go 1.26.6 MD5 and SHA-1 examples are pinned to commit `1ea5a71ad8ceb7b9f16b4b6f8ea4739a4327dd6e`; [provenance and license](../internal/scanquality/public/go/PROVENANCE.md) are retained. Each has three expected uses. Both native and non-cgo measurements detect all six, without false positives or collection errors in those two files. The original 31 cases have unchanged outcomes, including their defects.

Report schema 1.1.0 identifies each case as `original-synthetic` or `licensed-public-example`; exercised profiles now say `sample-only`. Go totals now include 8 cases, 9 true positives, 3 false positives and no misses (precision 0.75, recall 1). The apparent improvement from the original Go precision of 0.5 comes solely from added positive samples, not a detector fix. Inspect case-level results; these ratios are not ecosystem acceptance thresholds. The table below retains the original 31-case B1 measurement for comparison.

## What runs

`pqcscan-quality` accepts no target or credentials. It materializes one embedded source file at a time in an exclusively created temporary directory, invokes the real engine with repository, manifest and certificate collectors plus the default classical evaluator and a fixed evaluation time, then removes its temporary directory. Target code is never compiled, imported or executed. No external repository or provider is contacted. Output contains only case/profile identifiers, detector/rule/line facts, counts and parameter-mismatch field names; no raw source, absolute paths, finding snippets or provider material is emitted.

The original 31 synthetic cases cover eight semantic language targets, JWT calls, limited Rust/config comment negatives and two PQC identifiers. Two public Go examples bring the current total to 33. These are small samples, not representative ecosystem samples. General text and direct-manifest profiles are explicitly not exercised. Certificate/TLS collection is composed into the engine, but this corpus does not exercise certificate/TLS accuracy. No live behavior, approved algorithm implementation, policy correctness or compliance claim follows from an identifier match.

## Run locally

```sh
make test-scanner-quality
```

This compares observed counts and case details against separate native and non-cgo checkpoints. It also tests the measurement arithmetic, empty denominators, missing parameters, malformed corpus cases, cancellation and deterministic repeatability.

To inspect the measurements:

```sh
go run ./cmd/pqcscan-quality
```

The output identifies the OS, architecture, Go version, parser build mode, corpus version, matrix version, ruleset version and tool version. Completion with exit status zero means the measurement ran successfully; it does not mean all scanner findings were correct. Counts expose known defects.

## Definitions

- Detection unit: one expected rule ID at a source line within one case. The initial corpus avoids multiple legitimate same-rule calls on one line; future location/column-aware cases require a matching-schema revision.
- A true positive matches one expected unit, at most once. Extra observations are false positives; repeated same-rule/line observations are also counted as duplicates. Unmatched expectations are false negatives.
- Precision = true positives / observations. Recall = true positives / expected findings. A zero denominator is JSON null, never an invented 100 percent.
- Parameter accuracy = correct expected parameter values / all specified parameter checks. Missing findings and missing parameter values count against accuracy; unspecified parameters are not assessed. Detection can be correct while parameter extraction fails.
- Collection-error and incomplete-case counts refer to the engine's current coverage model. Zero does not establish semantic completeness. No overall aggregate quality score is published; profiles remain separate.
- Synthetic expectations in `internal/scanquality/corpus.json` and public-example expectations in `Load`/`public/go/PROVENANCE.md` are authored from source intent. The files under `internal/scanquality/testdata/baseline-*.json` record actual outcomes, including defects. They must not be substituted for expected correctness.

## Initial findings

| Profile | Cases | Native TP / FP / FN | Native parameter checks correct | Non-cgo difference |
|---|---:|---|---|---|
| Python cryptography | 6 | 4 / 0 / 1 | 4 / 6 | 3 / 6 parameter checks; multiline key size additionally missed |
| Go standard-library patterns | 6 | 3 / 3 / 0 | 2 / 2 | Same measured outcomes |
| Java JCA | 2 | 1 / 0 / 0 | Not assessed | Same measured outcomes |
| JavaScript Node | 2 | 1 / 0 / 0 | 1 / 1 | One additional descriptive-text false positive |
| TypeScript Node | 2 | 1 / 0 / 0 | 1 / 1 | Same measured outcomes |
| JavaScript JWT | 2 | 1 / 0 / 0 | Not assessed | One additional lookalike false positive |
| C OpenSSL | 2 | 1 / 0 / 0 | Not assessed | Same measured outcomes |
| C++ OpenSSL | 2 | 1 / 0 / 0 | 1 / 1 | Same measured outcomes |
| C#/.NET | 3 | 2 / 0 / 0 | 1 / 1 | One additional descriptive-string false positive |
| Rust lexical | 1 | 0 / 0 / 0 | Not assessed | Negative comment case only |
| Config lexical | 1 | 0 / 0 / 0 | Not assessed | Negative comment case only |
| PQC identifiers | 2 | 2 / 0 / 0 | Not assessed | Identifier inventory only |
| Generic text / direct manifests | 0 | Not exercised | Not assessed | Not exercised |

Native Python sample precision is 4/4 and recall is 4/5. These denominators are too small to support general accuracy claims. The Go sample precision is 3/6, driven by deliberate adversarial examples; it is not a population estimate of enterprise performance.

## Prioritized defects and follow-up

1. Go import lookalike becomes an RSA finding without validating the crypto package identity (`go-lookalike`).
2. `aes.NewCipher` produces an AES-GCM finding even though the source has not selected GCM (`go-aes-not-gcm`). The fixture excludes GCM; generic AES inventory is outside this initial rule oracle and is not counted as a missed finding.
3. `ecdsa.GenerateKey` also produces a DSA finding through overlapping patterns (`go-ecc`).
4. A Python direct function-import alias loses the RSA detection (`python-direct-import-alias`).
5. A Python wrapper call does not propagate the literal key size to the crypto call (`python-wrapper-parameter`).
6. Non-cgo Python loses multiline parameter extraction, and JavaScript/JWT/C# fallback admits extra descriptive/lookalike findings.

These are measured defects retained for PQC-052C, not fixed in this slice. Baseline tests detect any measurement change, including improvements: inspect the source/oracle and change the checkpoint deliberately after review. Do not change the oracle to match a bug. Do not claim a green regression check means acceptable accuracy. Product acceptance thresholds remain unapproved until a representative corpus exists.

## Remaining PQC-052B work

PQC-052B remains open beyond this B1 foundation: licensed public and approved representative repositories; per-library/version samples; broader algorithms/operations/parameter cases; explicit false-negative cases for wrappers/build variants; manifest and public-certificate/TLS ground truth; generated/vendor/minified/configuration scope; independent oracle review; measured resource behavior; and approved per-profile quality thresholds. Negative-only profiles remain unqualified for positive detection. Mainframe and new-language adapters must enter through the same measurement discipline.

The [support matrix](SCANNER_SUPPORT_MATRIX.md) remains a capability description with unmeasured ecosystem quality. The numbers here apply only to this corpus/version/build profile. See [ADR 0208](adr/0208-synthetic-scanner-quality-baseline.md).
