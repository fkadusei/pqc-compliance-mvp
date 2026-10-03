# ADR 0241: Broad discovery alongside reviewed scanner accuracy

Date: 2026-10-02
Status: accepted for PQC-052B2G5; no production qualification

## Decision

Use two lanes: broad pinned public-source discovery, and separate pre-authored
accuracy oracles plus independent adjudication. Stop serially admitting only one
small public repository before each detector fix. Finding counts, parsed files
and regression success cannot substitute for measured accuracy.

The first wave adds eight projects across all current language targets: 221
production source files plus eight licenses, 1,248,773 bytes. These are explicit
source selections, not whole-repository snapshots. Preserve the four existing
whole-project specimens/oracles. Reserve two new selections from detector tuning;
this convenience set is not a statistically representative holdout.

Explicit manual acquisition accepts only fixed public GitHub repositories,
commits and source scopes; no credentials, target URL or tenant authority. Refuse
redirects, truncated trees, symlinks, binary/non-UTF-8 data and resource overflow.
Stop at private PEM markers before reading subsequent body lines. Admit the entire
wave before publication; never overwrite an existing snapshot. Preserve original
bytes, source headers and licenses; never follow referenced keys, URLs or paths.

Ordinary tests never acquire, build or execute target source. SHA-256 sorted
path/NUL/body/NUL identities reuse the existing test-fixture drift boundary,
not upstream authentication or posture authority. Replacement requires a new
catalog field/version and re-pinning, never relabeling old digests. No product
cryptographic profile changes.

## Execution and evidence boundaries

Validate catalog/snapshot and sixteen authored source-location probes before
scanning. Stage identical source bytes in exclusive temporary roots and add an
explicit unsupported scope marker. The unassessed upstream remainder therefore
cannot support whole-repository GREEN. This is harness metadata, not an upstream
file, a policy override or a full coverage oracle.

Run both engines twice per selection. Preserve observations, coverage, failures
and parameter uncertainty. Optional reporting creates unique ignored directories
with minimized JSON/HTML overview plus existing per-selection reports. No customer
source enters Git. Detectors, rules, policies, schemas, databases and deployment
authority are unchanged.

Finding-at-location probes are not true-positive scoring: a candidate can have
incorrect algorithm, operation or parameters. Precision/recall remain null;
unreviewed extras are never labelled correct automatically.

## Consequences

Both modes finish without collection failures, but expose missing Go RSA signing,
dynamic JCA/KDF/hash, third-party JWT, WebCrypto, .NET PBKDF2/RNG and OpenSSL
constructor observations. Parser disagreements require review, not preference for
the higher count. C8A constructor-certainty repair remains the next fix; C8B and
C9A–E track broader gaps. Full reviewed inventories, negative/application waves,
fresh holdouts, library versions and independent threshold approval remain open.
