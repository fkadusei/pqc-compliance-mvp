# Understanding the corrected assessment

**Go RSA signatures (C9A):** signing and verification are separate source
observations with declared PKCS1v1.5/PSS and safe hash selectors. A hash enum is
not proof of the digest input or actual key strength. Unknown PSS signing options
can override the first hash argument, so the digest remains unknown. Weak/raw
requests fail/review, and no modern selection gains approval without missing
evidence. Source findings do not establish runtime success. [Limits](adr/0250-go-rsa-signature-source-evidence.md).

**Receiver context (C8C4C):** a nullable annotation or `!` is not proof of non-null
state. Null-conditional calls remain UNKNOWN/LOW operation. Selected same-class
readonly field calls are MEDIUM source context, not immutable object state,
runtime execution or key strength. Rejected/injected fields remain candidates;
unfinished semantic analysis reports failed coverage. Fixed reasons explain these
limits in reports. [Scope](adr/0249-bounded-csharp-receiver-context.md).

**Using context (C8C4B):** selected same-file global imports/aliases can establish
bounded source type context, but an import inside another namespace cannot.
Unresolved imports do not prove algorithm availability or safe use. A weak HMAC
factory keeps its failure/review when raw evidence is removed; it remains
construction, with unknown key/tag/strength. [Limits](adr/0248-bounded-csharp-using-scope.md).

**Declared frameworks (C8C4A):** “Declared framework” in the inventory shows a
project-file token, not an installed runtime or an algorithm. `declared:conditional`
and unresolved expression/import/selection/multiple-property markers are limits,
not approved configuration. Inventory counts can increase without crypto findings
changing. No source-to-project binding or build execution occurs; these records
cannot make an asset GREEN. [Scope](adr/0247-declared-dotnet-framework-context.md).

**Static MAC/hash and SHA-3 (C8C3):** a declared digest identifies a source API,
not key strength, tag length, purpose, runtime success or validated implementation.
Unsupported/unowned shapes remain LOW/UNKNOWN. SHA-3 Create remains construction;
HashData/TryHashData have separate source-call roles. Weak selections retain failure/
review, while modern and incomplete contexts stay GRAY. [Scope](adr/0246-csharp-static-mac-and-sha3-inventory.md).

**Construction versus use (C8C2):** creating an AES/KDF object is not proof of
encryption or derivation. A sized RSA creation is a generation request, not proof
that a key was successfully produced. Requested key/tag/work-factor values are
labelled configuration only; estimated strength stays unknown. Weak/invalid
requests remain failures, while unproven ownership stays LOW/GRAY. Current dashboard
numeric arrays exclude these C# requests so they do not mix with actual properties;
uses/operations remain visible. [Decision and limits](adr/0245-csharp-construction-and-request-semantics.md).

**Direct PBKDF2 source calls (C8C1):** the report now shows a safe literal iteration
count and declared digest when the exact API shape establishes them. A zero/negative
or below-floor request is RED; a known count meeting the floor is YELLOW/review,
not endorsement of a current work factor. Missing count stays GRAY. Passwords,
salts and requested output bytes are never retained or turned into key strength.
Two calls sharing a line remain separate findings. [Decision and limits](adr/0244-csharp-direct-pbkdf2-inventory.md).

**Hash/RNG inventory:** declared hash factories do not prove active hashing.
Cryptographic RNG construction is not generation; a generation API call is not
measured entropy or safe key usage. Those fields stay unknown. MD5/SHA-1 factory
selections remain visible security-use failures even without runtime proof;
modern selections remain review-only, not GREEN approval. The unchanged .NET
sample now has all nine authored API sites represented. [Limits](SCANNER_QUALITY.md).

**HMAC reporting now distinguishes three cases:** a construction/factory has
UNKNOWN/LOW operation; a selected typed-local ComputeHash has a source
message-authentication operation but unknown digest/key/tag/strength; an
unresolved receiver is a LOW-confidence `Unresolved MAC candidate`, not verified
crypto use. None proves runtime execution. Known weak construction still requires
attention. This C8A correction is HMAC-specific, not a completed review of every
RSA/AES/KDF construction. See [quality checkpoint](SCANNER_QUALITY.md).

For broader manual scanner testing, [the eight-language campaign](SCANNER_CAMPAIGN.md)
provides local overview and per-selection HTML/JSON reports. Those selections do
not cover whole upstream repositories: an explicit scope marker keeps that gap
visible. Finding counts and HIGH/MEDIUM detector labels are not measured language
accuracy. Sixteen source-location probes expose misses independently of the
visible findings; full algorithm/operation/parameter adjudication remains open.

The adopted visual layout uses colored dots alongside text labels, summary cards,
sticky navigation and local search/status filters. Explicit stored status values
drive filtering, not English labels or target text. Matching counts and Reset
filters distinguish the visible subset. Printing includes all findings and restores
the previous screen view. Coverage retains explicit counts, not a summed gap total.
This presentation update does not change policy; core correctness remains next.

The report now answers **what needs attention, why, and what to do next** before
showing detailed algorithm evidence. Open a finding's technical details for key
size, iterations, mode, detector, source locations and policy references.

## Meaning and limits

| Observed case | Combined assessment | Quantum dimension |
|---|---|---|
| MD5 cryptographic integrity; weak PBKDF2; security-sensitive general-purpose PRNG | RED: action required | GRAY: readiness not established |
| Apparent non-security SHA-1 checksum; HMAC without key/tag context | GRAY: investigate | GRAY |
| PBKDF2 above historical floor but missing salt/PRF/purpose/work-factor evidence | GRAY: investigate; classical review remains visible | GRAY |
| RSA/ECC vulnerable public-key use, even beside PQC observations | RED: migration required | RED |
| AES-GCM or PQC algorithm name without sufficient use evidence | GRAY: investigate | GRAY |

Detection confidence says how confidently an operation was recognized, not how
secure it is. A known failure remains RED despite incomplete coverage; missing
coverage also remains prominent. Source-library declarations and recorded lockfile
versions are inventory, not proof of installation or algorithm execution.

The current evaluator intentionally cannot issue affirmative quantum readiness:
there is no complete reviewed positive acceptance profile yet. Classical parameter
passes remain visible as bounded checks, not blanket certification. Do not describe
this safety correction as comprehensive cryptographic or production qualification.

## Versions and history

New reports use schema 1.5.0, CryptoDB 1.7.0, classical profile 1.5.0 and
`assessment.version = evidence-assessment-v2`. The evaluator's combined decision is
stored in JSON and shown by CLI/HTML. Report 1.4 history stays readable and immutable.
Rescan rather than editing old JSON, database rows or signed results. Old HTML cannot
retroactively gain a warning; treat its GREEN results as superseded until rescanned.

Hosted runners and receivers need a reviewed schema-1.5 compatibility rollout.
Do not bypass signature/version checks or reset the database. Interactive dashboard
three-dimensional results reflect new scans, but a combined-decision card and legacy
version warning need a separately tested DTO/UI update.

## Local verification

`go test ./internal/policy ./internal/classical ./internal/engine ./internal/report`
exercises the fixed-answer regression cases and real scan-to-HTML/JSON path.
The optional `scripts/test-report-browser.cjs` accepts only a report with synthetic
asset ID `assessment-review`; it checks parity, disclosure controls, dark mode,
mobile overflow and print export. It requires the existing web Playwright dependency
and a local browser (`PQC_REPORT_CHROME` may select installed Chrome). It starts no
server and makes no production/provider call. A print export is not an accessibility
or full PDF-layout qualification.

See [ADR 0217](adr/0217-evidence-assessment-correction.md) for the compatibility
decision and [validation](VALIDATION.md) for commands actually run.
