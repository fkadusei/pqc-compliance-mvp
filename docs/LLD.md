# Low-Level Design

## Package structure

- `cmd/pqcscan`: process entrypoint.
- `internal/app`: CLI parsing and scan orchestration.
- `internal/scanner`: `Scanner`, `Target`, and `Result` contracts.
- `internal/scanner/repository`: bounded source walk and rule matching.
- `internal/scanner/certificate`: bounded streaming public-PEM X.509 parsing and normalized certificate inventory; automatic DER fails closed.
- `internal/scanner/tls`: explicit TLS handshake inventory, pinned resolution, and network policy enforcement.
- `internal/cryptodb`: embedded, versioned JSON rules.
- `internal/detector`: per-file analyzers that classify searchable evidence and expose detector provenance.
- `internal/model`: normalized finding, component, error, and report schemas.
- `internal/policy`: pure readiness function.
- `internal/report`: JSON and auto-escaped HTML serialization.

## Plugin contract

```go
type Scanner interface {
    Name() string
    Supports(Target) bool
    Scan(context.Context, Target) Result
}
```

Plugins honor cancellation, return partial results with structured errors, avoid side effects, and must not expose secrets. A future capability descriptor will declare filesystem/network needs, supported target kinds, and rule/schema versions.

## Schemas

A finding has stable ID, rule ID/version, scanner, category, algorithm, cryptographic use, quantum-risk boolean, per-observation status, confidence, detector ID, evidence kind, optional semantic facts, source location, bounded evidence, and remediation. A CBOM component groups unique algorithms by source file. Report schema `1.4.0` also carries asset identity and optional owner name/email/team. Its JSON Schema is `docs/schema/report.schema.json`.

Certificate findings use detector `x509-parser-v1` and evidence kind `public-metadata`. The scanner recognizes `.pem`, `.crt`, `.cer`, and `.der`, but automatic inventory accepts only bounded PEM blocks whose type is exactly `CERTIFICATE`. A streaming line reader accumulates only those public blocks; private-key bodies are discarded without decoding or accumulation. Ambiguous DER fails closed without content reads. Coverage separately records certificate candidates analyzed, ignored, and failed. Reports retain subject, issuer, validity dates, public-key type/size or curve, and signature algorithm; they never retain raw certificate or key bytes.

TLS targets carry an explicit endpoint, SNI name, exact allowlist, and timeout through the scanner contract. The implementation resolves the allowlisted host once, rejects the full request if any returned IP is non-public or reserved, sorts approved addresses deterministically, and dials the approved IP rather than resolving again. It requires certificate verification and TLS 1.2 or newer. Findings record public certificate metadata, visible chain role/position, negotiated protocol, cipher suite, and `ConnectionState.CurveID`. ML-KEM hybrid groups are post-quantum key-establishment findings; classical groups remain quantum-risk findings. Scanner errors become GRAY audit reports rather than hidden failures.

Approved addresses are attempted sequentially within one total deadline, with the remaining time divided across remaining candidates. HTML renders collection errors before findings, labels TLS coverage as endpoint attempts and completed handshakes, includes asset ownership, and never describes a failed collection as a successful no-findings result. Required empty JSON collections serialize as arrays rather than `null`.

The standalone HTML report embeds an accessible light/dark theme control. On first load it follows `prefers-color-scheme`; later selections are stored locally under `pqcscan-theme`. The script is constant report code, performs no network access, and all report-supplied values remain rendered through Go's context-aware `html/template` escaping.

Schema changes are additive within a major version. M1 will use a canonical CBOM interchange profile (CycloneDX cryptographic assets where compatible).

The report package embeds schema 1.4.0 and validates the marshaled instance before any JSON file write using a Draft 2020-12 validator. Tests reject incomplete reports and compare the embedded schema structurally with the documented copy to prevent drift. Version 0.10 adds an optional `locations` array while retaining the primary `location`, making the change backward-compatible within schema 1.4.0.

After repository collection, findings are deterministically ordered by file, rule, and line. A line-level observation is merged into a semantic-call finding only when it has the same file, rule, and cryptographic use and its normalized evidence occurs inside that call fact. Semantic evidence remains primary, all supporting locations are de-duplicated and sorted, and distinct semantic calls are never collapsed. Readiness evaluation therefore counts distinct cryptographic uses rather than repeated observations.

Repository suppressions are loaded from a strict version-1 `.pqcscan-suppressions.json` document after detection and before policy evaluation. Entries match exact rule ID and normalized relative path, with an optional primary line. Owner, justification, and expiry are mandatory; unknown fields, duplicate IDs, expired dates, absolute paths, and root escapes are rejected. Suppressed findings remain in the report, active summary and readiness calculations exclude them, unused entries are exposed, and sensitive-key-material findings bypass suppression matching entirely.

## CryptoDB format

`rules.json` is embedded at build time and contains a semantic version and ordered rules. The detector layer supplies searchable text, evidence kind, confidence, detector ID, and optional normalized facts. Python Tree-sitter blanks comment/docstring nodes without changing offsets, canonicalizes common `as` aliases, and emits normalized multiline call/argument facts at the call's starting line. Evidence retains the exact source spelling. Parse errors, non-cgo, and non-macOS builds use `python-lexical-v1`; other formats use `pattern-fallback`.

Go uses the standard `go/parser`, `go/ast`, and `go/printer` packages. Comment spans are blanked while preserving line offsets; import aliases are resolved to package names; each call expression becomes a whitespace-normalized semantic fact at its starting line. Invalid/incomplete Go source falls back to `pattern-fallback` at MEDIUM confidence.

Java and JavaScript/TypeScript currently use a portable C-style lexical-semantic adapter. It blanks line and block comments while preserving offsets and string literals, extracts bounded balanced multiline calls, and normalizes Java static imports plus default, named, and CommonJS Node `crypto` aliases. Findings remain MEDIUM confidence because this adapter does not construct a language grammar tree. Unterminated comments or strings fail back to `pattern-fallback`. Native Tree-sitter Java and JavaScript grammars are the next detector upgrade.

The same offset-preserving comment filter covers C, C++, C#, and Rust before rule matching. A quote-aware line filter handles `#`, `;`, and `!` comment conventions for supported shell, Ruby, YAML, TOML, INI, properties, and OpenSSL-style configuration files. This layer intentionally preserves quoted markers and active directives; repository integration tests assert that comment-only crypto produces no findings.

## Policy logic

Evaluation is a pure function:

1. No recognized findings → GRAY.
2. Vulnerable asymmetric and PQC findings → YELLOW.
3. Any vulnerable asymmetric finding without PQC → RED.
4. Unknown/GRAY findings, scan errors, failed files, or unsupported candidate files with otherwise safe inventory → GRAY.
5. Only recognized non-vulnerable/PQC inventory with complete candidate-file coverage and no errors → GREEN.

Risk precedence is intentional: incomplete coverage does not downgrade a known RED or YELLOW target to GRAY.

Per-finding colors describe algorithm posture; report status describes the target. Future policy profiles may refine key sizes and approved algorithms, but evaluation remains deterministic and versioned.

## Error handling and privacy

Invalid CLI input and output failures are fatal. Individual unreadable files become structured scan errors so partial inventory survives, while the policy prevents GREEN. Evidence is trimmed to 160 characters and HTML-escaped. For `.pem`, `.key`, and inline source canaries, scanning stops at the first `BEGIN … PRIVATE KEY` header. Only the relative path, line, normalized type, and a constant evidence message are emitted. Opaque PKCS#12 and Java keystore extensions are classified before opening and generate marker-only findings. Encoded key bodies, container bytes, and fingerprints do not enter the result model or reports.

## Testing strategy

- Table tests for policy precedence and error behavior.
- Synthetic cross-language fixtures for RSA, ECC/ECDSA/ECDH, AES-GCM, ML-KEM, and ML-DSA.
- Repository integration test asserting every fixture algorithm is found.
- External five-repository acceptance harness validates status, Python/config coverage, two key-marker findings, and JSON/HTML canary safety.
- Next: golden JSON/HTML and end-to-end CLI tests.
- Native Go fuzz targets seed Python analyzer robustness and marker-first private-key body exclusion. Short local campaigns supplement deterministic corpus replays; scheduled CI runs bounded 60-second campaigns and race tests. A stable allocation-budget test and benchmark report allocations for a fixed-size source input.

## Coverage accounting

The repository walker counts every non-skipped file as discovered. Documentation, compiled Python artifacts, samples, licenses, Makefiles, and dependency manifests are deliberately skipped by source detection. The separate manifest collector processes recognized dependency files. Known code, configuration, shell, and key-container extensions are scanned. Other extensions are reported as unsupported. Directory exclusions include dependency/build folders, virtual environments, and Python caches. This is file-level coverage, not proof that every semantic crypto construct was understood.

Coverage retains `files_skipped` for report compatibility but does not present that ambiguous aggregate in HTML. `files_scanned` means source files analyzed; `manifests_*` describe dependency collection; `certificates_*` describe public-certificate collection; `files_intentionally_ignored` covers documentation/build metadata. Unsupported, failed, or unparsed certificate candidates prevent complete coverage. Intentionally ignored inputs do not.

Report JSON and HTML are rendered to private temporary files, synced, and atomically renamed with mode `0600`; output directories use `0700`. Existing reports require `--overwrite`. Atomicity is per artifact, so callers should still treat a complete command exit as the publication boundary.

Before opening any candidate file, the scanner resolves both the repository root and candidate through the filesystem and computes the candidate's relative location under the canonical root. A path equal to `..` or beginning with `../` is rejected as a structured failure. Directory symlinks are not followed by `WalkDir`; file symlinks are permitted only when their resolved targets remain inside the authorized root.

Supported files larger than 2 MiB and targets whose accepted files exceed 50 MiB fail closed. NUL-containing input is classified as binary. These failures prevent GREEN; future configuration may lower limits but must retain hard server-side maxima.

## Asset ownership and notifications

`Asset` has a stable ID, name, type, platform, system-generated last-scanned timestamp, and optional `Owner` with name, email, and team. When an owner is assigned, name and valid email are a pair; TLS assets require both plus platform. Ownership is target context and never changes readiness. The future dashboard must resolve owners through an authoritative directory and model notification requests as separate audited commands. Delivery records should include asset/scan IDs, recipient, initiating actor, template version, policy decision, timestamps, provider ID, state, and failure reason. Messages should link to an authorized dashboard view rather than attach source evidence.

## Extension points

AST detectors implement the repository detector layer; new target collectors implement `Scanner`; reporters consume `model.Report`; policy profiles consume findings without changing collectors. TLS accepts structured endpoint targets rather than arbitrary URLs. `internal/storage/sqlite` embeds ordered migrations and stores assets, immutable scans, normalized findings/components, and the original report JSON in one transaction. Historical scan rows snapshot owner and platform metadata so later asset updates cannot rewrite audit context. `history prune` requires an explicit age or per-asset count policy; foreign-key cascades remove child facts. `internal/comparison` is a pure function over two reports: it rejects cross-asset comparisons, matches findings by deterministic ID, classifies exact matches as unchanged, same-ID content changes as changed, and one-sided IDs as added or resolved.

`internal/scanner/manifest` walks only recognized manifest names under the same canonical-root and skipped-directory policy as source collection. Files are capped at 2 MiB. JSON and XML formats use standard-library parsers; line-oriented Go, requirements, TOML, and Gradle parsing is deliberately bounded. A curated ecosystem/name catalog filters general dependencies. Matches emit `model.Component` records with type `crypto-library-dependency`, version, ecosystem, dependency scope, and manifest path. The repository detector skips manifest files so descriptive dependency metadata cannot create algorithm-use findings. SQLite migration 002 adds queryable dependency metadata columns while retaining the full component JSON.
