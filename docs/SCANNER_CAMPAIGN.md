# Broad scanner test campaign

Slice: **PQC-052B2G5** · [ADR 0241](adr/0241-broad-public-scanner-campaign.md)

**PQC-052C9G follow-up:** the same independently reviewed securecookie
tree now shows two exact `crypto/cipher.NewCTR` source regions at 402/420 in
both builds. A constructor is one finding; only an immediate same-block
local `XORKeyStream` changes that finding to a transform-source role. Nested
branches remain source observations, not runtime proof. Findings rise six→eight
without changing the original eight broad campaign selections or their
frozen desired/observed tuples. One unsupported file keeps GRAY. CTR mode is
visible, but block algorithm, IV safety, encrypt/decrypt direction and
authentication remain unknown. [ADR 0258](adr/0258-bounded-go-ctr-stream-source-context.md)
retains limits; MAC interface computation remains C9H.


**PQC-052C9F follow-up:** a separate, complete 14-file BSD-licensed
`gorilla/securecookie` v1.1.2 positive public library is pinned after a
source-first independent review. Both Go build modes previously found two
runtime HMAC constructors and two test-only HMAC/AES constructors; the
reviewer accepted those four observations and identified missing RNG,
constant-time comparison, CTR and MAC interface semantics. C9F adds only
direct `crypto/rand` read and `crypto/subtle.ConstantTimeCompare` evidence at
runtime lines 517/384, leaving six total findings, one unsupported file and
GRAY posture in each mode. CTR, MAC interface and conditional AES remain
unrepresented. The reviewed library is distinct from the original eight
selected campaign scopes, so their source identities and frozen observations
are not rewritten. See [provenance](../testdata/public_repositories/gorilla-securecookie-v1.1.2/PROVENANCE.md)
and [quality evidence](SCANNER_QUALITY.md). No ecosystem rate follows.


**PQC-052B2G6C1 follow-up:** two complete, licensed public MarkupSafe trees
at exact 2.1.5 and 3.0.4 commits are frozen as a package-runtime-negative,
version/build-form holdout outside the eight-project discovery set. All tracked text,
including Python/C source, setup/pyproject metadata, licenses and the later
lockfile, is retained without target execution or dependency installation.
An author-drafted zero-direct-crypto oracle was recorded before scan and is
separate from mode-specific observations. Both modes report zero findings and
GRAY, but native scope has 21/16 unsupported files and non-cgo additionally
fails one/two bounded-analysis Python files. A non-author review subsequently
found one direct 2.1.5 release-workflow SHA-256 site; the corrected whole-tree
oracle was independently confirmed without changing the original. These are
correlated versions of one library, not independent application samples or an
accuracy rate. The catalog is source-first and blind to findings; fresh
representative applications and customer evidence remain open. See
[quality record](SCANNER_QUALITY.md), [provenance](../testdata/public_holdouts/markupsafe/PROVENANCE.md)
and [ADR 0256](adr/0256-versioned-public-no-crypto-holdout.md).

**PQC-052B2G6B follow-up:** native Python v4 and lexical v2 mask inert
quoted text before matching. The B2G6A Python no-crypto application now has
zero findings/GRAY in both modes; its desired zero is unchanged. Actual RSA
calls and selected literal sizes remain visible. The pinned eight-project
campaign conserves its prior finding locations in both modes; detector
provenance and matrix 1.28.0 label the new interpretation. The source-first
review packet remains blind and unapproved. This is one false-positive repair,
not broad Python or cross-language accuracy approval. [ADR 0255](adr/0255-python-inert-string-source-closure.md).

**PQC-052B2G6A preparation:** `make scanner-campaign-review-packet` emits a
source-first manifest for all eight pinned selections: 221 source paths with
test-only hashes and sixteen selected call locations, but no observed rules,
answer key or reviewer approval. A reviewer independent of the oracle author
must inspect the source and record complete expected uses, parameters,
non-security purpose, negative regions, extras and disagreements before seeing
`make scanner-campaign-report` output. Eight original two-file no-crypto
applications exercise each current language in both parser modes. The first
run found seven zero-finding applications and one Python quoted-string false
RSA/RED; B2G6B corrects that historical observation. The desired zero remains
unchanged. See [quality measurements](SCANNER_QUALITY.md)
and [review procedure](SCANNER_ORACLE_REVIEW_PACKET.md). No threshold or broad
language-cell accuracy claim follows. Fresh independently held-out application
versions and actual non-author adjudication remain B2G6 work.

**PQC-052C9E follow-up:** fresh C/C++ OpenSSL RSA fixtures independently
define allocation, context, configuration, generation and negative ownership
cases before measurement. The pinned POCO selection now has six role-specific
OpenSSL RSA calls in both modes, including previously missed `RSA_new()` at
RSAKeyImpl.cpp:311 and separate key-generation request at 319. Old generic
rows at 76/84/319 are explicitly replaced with narrower roles. Five exact
fallback exception-message rows in EVPPKey.cpp, RSADigestEngine.cpp and
RSAKeyImpl.cpp are adjudicated inert; the historical checkpoint is unchanged.
Current POCO counts are 21 native and 29 fallback, zero collection failures.
All other selected projects conserve their prior observations. These are
bounded source findings, not an accuracy rate, actual key evidence, active
build selection or provider/runtime qualification. Rules 1.21.0/matrix
1.27.0/classical 1.19.0/corpus 1.3.3. [ADR 0254](adr/0254-bounded-openssl-rsa-source-context.md).

**PQC-052C9D follow-up:** the new typed WebCrypto detector is developed and
scored against fresh HMAC/RSA-OAEP JavaScript/TypeScript fixtures, not the
reserved jose selection. All eight unchanged campaign selections still pass
their prior-observation conservation tests in native and non-cgo modes. The
reserved TypeScript selection now has 13 native and 24 fallback findings, with
zero collection failures; these added candidates have no independently
adjudicated correctness claim. The pre-existing C# collection failure remains.
CryptoDB 1.20.0/matrix 1.26.0/classical 1.18.0/corpus 1.3.2 version the new
sample-level interpretation. Historical B2G5 and C9C counts below remain
unchanged. [ADR 0253](adr/0253-bounded-webcrypto-source-evidence.md).

**PQC-052C9C follow-up:** JSONWebtoken has three actual owned JWS source sites
in both modes: sign.js:232 streaming construction, sign.js:246 signing and
verify.js:165 verification. All selectors remain unknown; zero collection errors
or failed files. Native previously missed all three; fallback previously emitted
five algorithm/curve declarations at sign.js:14, verify.js:11/13 and
lib/validateAsymmetricKey.js:6/11. Exact source-backed negative adjudication removes
those false positives without rewriting the historical snapshot. Other current
counts remain Python 3, Go 6, Java 6, TypeScript 3/14, C 6, C++ 18/31, C# 16
(native/fallback where different); the pre-existing C# collection failure remains.
This is source visibility, not runtime behavior or ecosystem recall. Rules 1.19.0,
JS JWT/lexical v4, matrix 1.25.0/classical 1.17.0. Next C9D uses fresh fixtures,
not the reserved jose selection. [ADR 0252](adr/0252-bounded-javascript-jwt-source-evidence.md).

**PQC-052C9B follow-up:** the unchanged Spring Security source selection now has
six findings in both native and non-cgo modes, up from one, with zero failed files
or collection errors. Five added Java JCA factory locations are independently
source-anchored, including the additional dynamic KDF call in `CipherUtils.java:59`.
`SHA` is recognized as SHA-1; dynamic KDF/hash selectors remain unknown. Rules
1.18.0, Java v5 (new rules only), matrix 1.24.0 and classical 1.16.0 identify the
interpretation. Other broad-selection tuples are preserved. This is bounded
source visibility, not complete Java precision/recall or ecosystem qualification;
see [quality evidence](SCANNER_QUALITY.md) and [ADR 0251](adr/0251-java-kdf-hash-factory-evidence.md).

**C8C3:** both-mode counts remain unchanged. One reviewed ASP.NET HMACSHA1.TryHashData
site changes rule ID to csharp-static-mac without losing SHA-1 review/key uncertainty;
all other frozen tuples and nine Otp.NET sites remain. The 13-call synthetic fixture
is separate from independent ecosystem accuracy. C# v7/rules 1.14.0/matrix 1.19.0/
classical 1.12.0; C8C4 remains open.

**C8C2:** selected construction/request interpretation is corrected with unchanged
eight-project counts and prior tuple conservation in both modes. Otp.NET retains
its nine-site oracle; ASP.NET retains sixteen findings. These are source/local
results, not approved accuracy or runtime claims. Current C# v6/rules 1.13.0/matrix
1.18.0/classical 1.11.0; ADR 0245 records policy/metadata/presentation boundaries.

**C8C1 follow-up:** four direct ASP.NET PBKDF2 calls are now visible with unknown
constant/wrapper/field parameters. Both modes grow twelve→sixteen C# findings;
prior guarded observations and all nine Otp.NET sites remain. Other project counts
are unchanged. Source-only/local, not runtime/strength or ecosystem qualification.
Current versions: C# v5/rules 1.12.0/matrix 1.17.0/classical 1.10.0. C8C2–4 remain
open; historical counts below are not rewritten. See ADR 0244.

**C8B follow-up:** hash/RNG inventory now matches all nine separate unchanged
Otp.NET sites in both modes. ASP.NET reserved-source findings grow six→twelve;
its RandomNumberGenerator.Fill probe is now represented while direct framework
PBKDF2 remains open. Other broad counts and prior tuple conservation are unchanged.
These are source observations, not implemented entropy or full .NET precision/
recall. Original B2G5 table/counts below remain historical; regenerate reports
for C# v4/rules 1.11.0/matrix 1.16.0/classical 1.9.0. C8C/C9/B2G6 remain open.

**C8A follow-up:** HMAC interpretation is now versioned v3/rules 1.10.0/matrix
1.15.0/classical 1.8.0. Both modes preserve all prior tuples from the first wave
(39 native / 68 fallback), with explicit LOW/UNKNOWN replacements permitted for
previously over-attributed HMAC receivers. This guard is not correctness approval.
The original counts/probes below remain the B2G5 historical checkpoint; the
separate unchanged Otp.NET oracle gains one computation and corrected constructor
context. C8B hash/RNG and C9 gaps remain open. Run the report target for fresh
version-labelled output; previous reports are preserved.

## First wave: actual observations

Eight new source selections span every implemented language: **221 production
source files plus eight licenses**, 1,248,773 bytes. Together with four existing
whole-project specimens, twelve public projects are represented, not twelve
whole-repository scans. Exact commits, paths, licenses, bytes and test-only
SHA-256 identities are in [catalog.json](../testdata/scanner_campaign/catalog.json).
Acquired 2026-10-02; original bytes and per-file copyright/license notices remain.
These are test specimens, not recommended product dependencies.

| Language | Project / source scope | Files | Native findings | Fallback findings |
| --- | --- | ---: | ---: | ---: |
| Python | [ItsDangerous](https://github.com/pallets/itsdangerous), package Python source | 8 | 3 | 3 |
| Go | [golang-jwt/jwt](https://github.com/golang-jwt/jwt), root non-test Go | 21 | 2 | 2 |
| Java | [Spring Security](https://github.com/spring-projects/spring-security), crypto production Java | 62 | 1 | 1 |
| JavaScript | [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken), entry points/lib | 12 | 0 | 5 |
| TypeScript | [jose](https://github.com/panva/jose), lib; tuning-reserved | 16 | 3 | 14 |
| C | [curl](https://github.com/curl/curl), five digest/HMAC/OpenSSL files | 5 | 6 | 6 |
| C++ | [POCO](https://github.com/pocoproject/poco), Crypto implementation | 24 | 18 | 31 |
| C# | [ASP.NET Core](https://github.com/dotnet/aspnetcore), Identity core; tuning-reserved | 73 | 6 | 6 |

Both modes finish all selections with zero collection errors/failed files.
Repeat scans preserve findings/coverage/posture. **Execution is not accuracy.**
Each scan includes a staging-only `SELECTION_ONLY.campaign-scope` marker so the
unassessed upstream remainder cannot support whole-repository GREEN.

Six of sixteen pre-authored direct-call locations have a finding in both modes;
ten have none. This is **not 37.5% language recall**: the full inventories are not
adjudicated and a candidate at the right location can have wrong semantics.
Overview JSON exposes each probe's observed rules; precision and recall are null.

## Concrete repair backlog

| Label | Evidence and next work |
| --- | --- |
| C8A / C8B | Repair Otp.NET constructor certainty first. ASP.NET PBKDF2/RNG selected sites are unrepresented; add reviewed .NET operation/KDF/RNG inventory without guessing key/entropy properties. |
| PQC-052C9A | Direct stdlib RSA signing/verification gap repaired: four pinned sites now represented, JWT-Go 2→6 findings. Exact import/alias/shadow admission; dynamic hash/options/key context remains unknown. Wider Go qualification remains open; ADR 0250. |
| PQC-052C9B | Repaired for five measured Spring Security factory sites. Broader provider/configuration/build/runtime evidence and independent Java qualification remain open; see ADR 0251. |
| PQC-052C9C | Repaired for three measured JWS source sites in both modes, with unknown dynamic selectors; five fallback declaration false positives explicitly removed. Broader JS/TS ownership, library/build/runtime and independent qualification remain open; ADR 0252. |
| PQC-052C9D | Repaired with fresh HMAC/RSA-OAEP WebCrypto fixtures and explicit source-only roles; reserved jose remains unadjudicated for new candidates. |
| PQC-052C9E | Repaired for six POCO OpenSSL RSA source roles, including `RSA_new`; three generic role replacements and five inert fallback-message adjudications. Current counts 21/29 remain unqualified. |
| PQC-052C9F | Repaired exact Go crypto/rand-read and constant-time-compare source sites in the independently reviewed securecookie tree. Both modes rise four→six, while CTR/MAC-interface/indirect AES and Go ecosystem qualification remain open; ADR 0257. |
| PQC-052C9G | Repaired two reviewed securecookie NewCTR/adjacent local keystream source regions, six→eight in both builds; block, IV, direction and authentication stay unknown, and MAC interface remains C9H. No Go-wide qualification; ADR 0258. |

These are scanner gaps, not upstream vulnerability findings. Two selections are
reserved from tuning, not independent/statistical holdouts. Write separate
development fixtures; use reserved selections for post-fix evaluation.

## Repeat and inspect

The pre-C8A tuple guard runs automatically in the broad test. It preserves prior
observations, not necessarily prior certainty or algorithm interpretation. A
reviewed unresolved replacement is visible and must have LOW/UNKNOWN semantics;
future false-positive removals require explicit adjudication, never blind
rewriting of the baseline from a new scanner output.

No network, database, Docker, IdP or target dependency installation is needed:

```sh
make test-scanner-campaign
make scanner-campaign-report
```

The report target prints new `index.html` locations beneath ignored
`pqcscan-output/scanner-campaign/`, linking eight per-selection reports. Prior
runs are preserved. `summary.json` has counts, algorithm labels and probe
locations, not raw source, credentials or key bodies. Per-selection reports use
the existing source-evidence renderer and stay local; do not publish customer
source/private reports. Ordinary `make test-scanner-quality` also runs the offline
campaign, alongside the separate desired/observed corpus and whole-project oracles.

## Next waves and acceptance

1. Independently adjudicate full per-selection algorithms, operations, parameters,
   negatives and extra findings; preserve disagreements, not output-derived answers.
2. Add different application/library versions, wrappers/build variants and
   generated/vendor/minified scope across languages alongside fixes.
3. Add a no-crypto/application negative wave and fresh holdouts. Crypto-rich
   modules alone cannot establish false-positive behavior.
4. Repair common high-impact gaps and rerun all languages/both modes after each
   fix, preserving historical results.
5. Approve per-language/library/parser thresholds independently only from
   sufficiently representative positive, negative and parameter evidence.

Customer/defense/financial samples need authorization and restricted storage.
Public source breadth does not require production infrastructure. New languages
and mainframes remain [planned](SCANNER_COVERAGE_PLAN.md), not part of this wave.
