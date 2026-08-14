# Low-Level Design

## Package structure

- `cmd/pqcscan`: process entrypoint.
- `internal/app`: CLI parsing, local target/output validation, JSON/HTML publication, and optional SQLite history persistence.
- `internal/engine`: reusable repository/TLS orchestration, scanner aggregation, suppression application, policy evaluation, summary/conclusion logic, and normalized report construction.
- `internal/scanner`: `Scanner`, `Target`, and `Result` contracts.
- `internal/scanner/repository`: bounded source walk and rule matching.
- `internal/scanner/certificate`: bounded streaming public-PEM X.509 parsing and normalized certificate inventory; automatic DER fails closed.
- `internal/scanner/tls`: explicit TLS handshake inventory, pinned resolution, and network policy enforcement.
- `internal/cryptodb`: embedded, versioned JSON rules.
- `internal/detector`: per-file AST/Tree-sitter and bounded lexical analyzers that classify searchable evidence, normalize semantic facts, redact non-algorithm arguments, and expose detector provenance.
- `internal/model`: normalized finding, component, error, and report schemas.
- `internal/policy`: pure readiness function.
- `internal/policyprofile`: strict immutable regional/industry/organization profile schema, semantic validation, deterministic digest, effective-window and compatibility checks. It has no target I/O and is not an evaluator.
- `internal/contentdigest`: closed algorithm-labelled digest registry shared by immutable control-plane documents; new records use SHA3-384 while historical allowlisted digests remain verifiable.
- `internal/assetgraph`: strict immutable asset attribute/relationship schemas, reviewed type catalog, provenance/validity validation, and deterministic content identity. It has no scanner or query execution behavior.
- `internal/report`: JSON and auto-escaped HTML serialization.
- `internal/execution`: strict control-plane `ScanJob` and `ScanResultEnvelope` contracts, evidence policy, job state machine, and embedded schema validation. This package is a transport boundary and does not decide readiness.
- `internal/worker`: repository-job orchestration, governed acquisition interface, private ephemeral workspace ownership, evidence enforcement, hybrid key-custody interface, strict control-plane HTTP client, and durable exact-submission outbox.
- `internal/storage/postgres`: organization-scoped hosted persistence, checksummed migrations, transaction-local tenant context, governed assets, immutable asset context, policy profiles, jobs/runner public keys, leased job acquisition, atomic signed-result acceptance, and audit records.

## Plugin contract

```go
type Scanner interface {
    Name() string
    Supports(Target) bool
    Scan(context.Context, Target) Result
}
```

Plugins honor cancellation, return partial results with structured errors, avoid side effects, and must not expose secrets. A future capability descriptor will declare filesystem/network needs, supported target kinds, and rule/schema versions.

## Engine contract

`engine.NewDefault(toolVersion)` loads the embedded CryptoDB and production repository, manifest, certificate, and TLS collectors. `engine.New(toolVersion, Dependencies)` injects a clock, scanner implementations, repository suppression loader, and `classical.Policy` for deterministic tests, organization profiles, and future workers. A nil policy selects the reviewed `classical.NISTBaseline`. `ScanRepository` and `ScanTLS` accept validated worker-local targets plus normalized asset metadata and return `model.Report`; they do not parse CLI flags, clone repositories, authorize targets, write files, persist history, send results, or notify owners.

After suppression, the engine invokes the existing PQC policy and the separate classical/standards evaluator over the same immutable observations and coverage. The classical evaluator may add `classical_security` and `standards` annotations but must not change `Finding.Status`, `QuantumRisk`, suppression state, or PQC aggregate status. This invariant has direct tests.

The engine copies the caller's asset, sets one UTC completion timestamp for both `generated_at` and `asset.last_scanned`, preserves scanner order, merges collector coverage, retains structured collection errors, applies suppressions only to repository findings, invokes the pure readiness policy, excludes suppressed observations from summary counts, and constructs report schema 1.4.0. Context cancellation is terminal and does not publish a partial success report. Collection failures returned inside `scanner.Result` remain auditable GRAY reports.

CLI and worker adapters resolve their respective authority boundaries before calling the engine. The CLI validates local paths, owner email, output replacement, and optional SQLite identity. The worker validates its lease, delegates the governed integration and immutable commit to an acquisition adapter, creates a private ephemeral workspace, invokes the same engine, removes source, applies evidence transport policy, and binds the report into `ScanResultEnvelope`.

## Schemas

A finding has stable ID, rule ID/version, scanner, category, algorithm, cryptographic use, quantum-risk boolean, per-observation status, confidence, detector ID, evidence kind, optional semantic facts, source location, bounded evidence, and remediation. A CBOM component groups unique algorithms by source file. Report schema `1.4.0` also carries asset identity and optional owner name/email/team. Its JSON Schema is `docs/schema/report.schema.json`.

Asset-context schema 1.0.0 is separate from the report and scan-job schemas. `AttributeSet` contains one governed asset ID, immutable numeric version, bounded `organization.*` attributes, provenance, and validity. `Relationship` adds an immutable ID/version, two distinct governed asset IDs, and one ID from the embedded relationship catalog. Values are primitives or short string lists; scripts, queries, nested objects, credentials, secrets, and unknown fields are rejected. Embedded contracts must match `docs/schema/asset-attribute-set.schema.json` and `docs/schema/asset-relationship.schema.json`.

Certificate findings use detector `x509-parser-v1` and evidence kind `public-metadata`. The scanner recognizes `.pem`, `.crt`, `.cer`, and `.der`, but automatic inventory accepts only bounded PEM blocks whose type is exactly `CERTIFICATE`. A streaming line reader accumulates only those public blocks; private-key bodies are discarded without decoding or accumulation. Ambiguous DER fails closed without content reads. Coverage separately records certificate candidates analyzed, ignored, and failed. Reports retain subject, issuer, validity dates, public-key type/size or curve, and signature algorithm; they never retain raw certificate or key bytes.

TLS targets carry an explicit endpoint, SNI name, exact allowlist, and timeout through the scanner contract. The implementation resolves the allowlisted host once, rejects the full request if any returned IP is non-public or reserved, sorts approved addresses deterministically, and dials the approved IP rather than resolving again. It requires certificate verification and TLS 1.2 or newer. Findings record public certificate metadata, visible chain role/position, negotiated protocol, cipher suite, and `ConnectionState.CurveID`. ML-KEM hybrid groups are post-quantum key-establishment findings; classical groups remain quantum-risk findings. Scanner errors become GRAY audit reports rather than hidden failures.

Approved addresses are attempted sequentially within one total deadline, with the remaining time divided across remaining candidates. HTML renders collection errors before findings, labels TLS coverage as endpoint attempts and completed handshakes, includes asset ownership, and never describes a failed collection as a successful no-findings result. Required empty JSON collections serialize as arrays rather than `null`.

The standalone HTML report embeds an accessible light/dark theme control. On first load it follows `prefers-color-scheme`; later selections are stored locally under `pqcscan-theme`. The script is constant report code, performs no network access, and all report-supplied values remain rendered through Go's context-aware `html/template` escaping.

Schema changes are additive within a major version. M1 will use a canonical CBOM interchange profile (CycloneDX cryptographic assets where compatible).

### Execution schemas

`ScanJob` 1.0.0 is an immutable request for a managed, connector, or CI runner. It carries organization/job/actor IDs, request/deadline times, governed asset and directory-owner snapshot, execution mode, immutable target, SHA-256-addressed ruleset and policy, and evidence policy. Repository jobs identify an authorized integration/repository/ref and require a 40- or 64-character hexadecimal commit. They deliberately cannot carry clone URLs, credentials, or worker-local paths. TLS jobs carry endpoint, SNI, exact allowlist, and a 1–30 second timeout.

`ScanResultEnvelope` 1.0.0 binds the existing report schema to job, organization, asset, runner identity/version/mode, immutable repository commit or TLS endpoint, ruleset and policy digests, evidence policy, and runner start/completion times. Asset, owner, platform, canonical target, last-scanned time, and runner/tool version must match the authorized job and embedded report, which is independently validated against report schema 1.4.0. Server receipt/acceptance time is not runner supplied. Failed and cancelled jobs are state events, not empty result envelopes.

`ResultSubmission` 1.0.0 is the legacy runner transport wrapper. It carries lease ID and monotonically increasing attempt, a 32–128 character high-entropy idempotency key, registered key ID, algorithm, UTC signature time, the result envelope, and one Ed25519 signature over canonical claims and the envelope digest. It remains parseable only so pre-migration leases can finish; no new lease uses this profile, and it is never represented as post-quantum protection.

`HybridResultSubmission` 1.1.0 is the required contract for profile `ML-DSA-65+Ed25519-v1`. It contains two ordered, distinct key descriptors and requires both signatures over identical canonical claims: schema/profile, lease, attempt, idempotency key, UTC signature time, envelope digest, and both signer descriptors. ML-DSA uses the fixed domain-separation context `pqcscan-result-submission-v1`. The initial provider is pinned CIRCL 1.6.3 behind this execution boundary. Strict schema parsing, exact signature sizes, tampering, signer order, key substitution, and all-of verification are tested.

Hybrid acceptance receives authoritative server state: UTC receipt time, immutable job, current job state, active tenant/job/runner lease, the lease-bound ordered verification-key pair, compatibility allowlists, and any existing receipt for the idempotency key. It revalidates job/report binding, both signatures and key lifetimes, lease identity/attempt/profile/signers, runner/tenant binding, accepted result/report/runner versions, scan/signature chronology, job deadline, and server receipt within the lease. An exact signed-object retry returns the original server receipt even after the job becomes terminal; a newly randomized ML-DSA signature or any other content change under the same idempotency key fails. A new key cannot reopen a terminal job.

The pure validator does not by itself prevent races. `internal/storage/postgres` locks the job and lease, reloads both authoritative registered keys and any prior receipt, and inserts a unique `(organization_id, job_id, idempotency_key)` receipt, full dual-signed submission, immutable result, closed lease, terminal `COMPLETED|PARTIAL` transition, and audit event in one serializable transaction guarded by job/lease versions. Exact retries return the durable receipt without rewriting terminal state. Workload identity or mTLS must still authenticate the transport in addition to the content signatures; runner private keys belong in a platform keystore/KMS and never in jobs, reports, logs, or PostgreSQL.

### PostgreSQL repository contract

The hosted store receives a `database/sql` handle rather than owning provider-specific connection configuration. Administrative callers run embedded migrations; runtime callers use the restricted application role. Every operation starts a transaction, applies `set_config('app.organization_id', organizationID, true)`, and relies on forced row-level security plus organization-bearing composite relationships. The organization must come from authenticated API context, never an untrusted request field.

`UpsertOrganization`, `UpsertAsset`, and `CreateJob` form the provisioning path. `RegisterAssetAttributeSet` and `RegisterAssetRelationship` add immutable context only after strict validation and governed same-tenant asset checks; exact retries return original metadata and changed content conflicts. Composite foreign keys, forced RLS, INSERT/SELECT-only runtime grants, actor-bound audit, and digest verification protect storage and reads. Job creation validates the strict execution contract and requires its owner/platform snapshot to match the governed asset row; it does not copy or interpret relationships. `RegisterRunnerKey` stores only algorithm-bound public verification bytes: 32 bytes for Ed25519 or 1,952 bytes for ML-DSA-65. Key IDs are immutable, rotation adds a new key, and `RevokeRunnerKey` records one server-authored UTC revocation time idempotently while emitting exactly one actor-bound audit event. PostgreSQL enforces the same algorithm/size pairing. `LeaseNextJob` requires the runner to name a distinct ordered ML-DSA-65/Ed25519 pair, checks both registrations and validity windows, stores both IDs and the profile on the lease, expires stale leases, uses `FOR UPDATE SKIP LOCKED`, increments the attempt, and limits expiry to the job deadline. Generated algorithm columns plus composite foreign keys independently prevent an ID from being used under the wrong algorithm. `AcceptHybridResult` delegates deterministic cryptographic and chronology decisions to `internal/execution` while holding database locks. `AcceptResult` is restricted by the authoritative lease profile to legacy rows backfilled by migration.

Migrations are embedded and sorted by filename. A session advisory lock serializes migration processes; each recorded SHA-256 checksum prevents rewriting history. The development bootstrap grants the runtime role only explicit DML access, so migration metadata and future tables remain unavailable until deliberately granted. See `docs/POSTGRES_DEVELOPMENT.md` and ADR 0028.

### HTTP control-plane contract

`internal/controlplane` depends on a narrow store interface and the standard `http.Handler` contract. An `Authenticator` returns a typed `Principal` with organization, subject, principal type, and roles. Middleware requires a user with `organization-admin` for governed asset, exact asset-context, catalog, job, and runner-public-key operations; lease and result endpoints require a runner principal. Organization and runner arguments passed to PostgreSQL always come from that principal. The catalog handler reads only the reviewed embedded catalog; registration handlers parse the strict schemas before persistence and bind manual provenance to the authenticated actor in storage.

Job creation accepts an asset ID and execution inputs only. The handler reloads the current governed asset/owner, generates the job ID and request timestamp, and sets `requested_by` to the authenticated subject. Asset and runner-key mutations pass that subject into the repository. Those changes, job creation, leasing, result acceptance, and organization provisioning write audit events in the same transaction as the authoritative mutation. Runner leasing ignores caller-selected tenant/runner values but requires the exact profile and signer references; the response repeats the authoritative binding. Hybrid result upload parses schema 1.1.0, rejects tenant or runner mismatch before storage, then invokes atomic all-of acceptance. Explicit response DTOs expose profile and signers while isolating the external snake_case contract from Go/database structs.

The local static bearer adapter stores SHA-256 token digests, uses constant-time digest comparison, requires high-entropy whitespace-free values, and loads them from a size- and permission-checked file. It is an adapter for development and deterministic tests. Production adapters must validate OIDC issuer/audience/time/organization/role claims for users and workload identity or mTLS for runners. See `docs/CONTROL_PLANE_API.md` and ADR 0029.

### Worker contract

`internal/worker.Runner.RunOnce` is the shared managed/connector/CI orchestration seam. Before requesting new work it retries one complete signed submission from `Outbox`. A new lease request carries runner version, execution mode, requested TTL, required hybrid profile, and the exact ordered signer references. The returned job and lease must bind the configured runner, mode, tenant, job, active attempt, deadline, and the same signer pair. This slice supports repository jobs only; unsupported targets fail closed.

`RepositoryAcquirer` accepts only `execution.RepositoryTarget`. `WorkspaceAcquirer` creates a worker-owned private child under a configured non-symlink root and passes an empty destination plus the governed integration/repository/ref/commit to `RepositorySource`. The provider must return the exact repository and commit identities. Substitution, a relative root, or replacement of the destination by a symlink is rejected. Cleanup may delete only the exact generated child. Provider implementations must independently verify that the materialized Git object equals the authorized immutable commit and must obtain short-lived credentials by `integration_id`; the browser/job cannot supply transport authority.

After acquisition the runner calls `engine.ScanRepository`, deletes the source workspace, rewrites the report target to the governed `repository@commit`, applies metadata-only redaction or UTF-8-safe bounded evidence, and validates the complete envelope against the original job. It then calls `HybridSigner`, whose production implementation owns non-exportable private-key operations. `MemoryHybridSigner` exists only for local tests and development.

`FileOutbox` persists the full schema-valid `HybridResultSubmission` before upload. Its directory is private and single-process-owned; entries are identity-named, bounded `0600` regular JSON files published by sync plus atomic rename. Pending reads reject symlinks, public files, unexpected names, invalid schemas, or name/content identity mismatch. Safe orphaned temporary files from an interrupted pre-rename write are removed. Accepted results are removed only after the worker verifies status plus every receipt binding. An HTTP/network or receipt error leaves the exact randomized ML-DSA submission for retry.

`HTTPControlPlane` accepts only an origin URL, requires HTTPS except for an explicit loopback-development option, requires a bounded client timeout, refuses redirects, obtains a bearer value from an injected source, limits response bytes, requires JSON media type, and rejects unknown or trailing fields. HTTP error bodies are not included in returned errors. Production transport still requires workload identity or mTLS; a static bearer source does not satisfy that requirement.

All three JSON boundaries reject unknown properties and trailing values. Job transitions are `QUEUED -> RUNNING|CANCELLED` and `RUNNING -> COMPLETED|PARTIAL|FAILED|CANCELLED`; terminal states cannot transition. The current CLI does not yet consume these contracts.

The report package embeds schema 1.4.0 and validates the marshaled instance before any JSON file write using a Draft 2020-12 validator. Tests reject incomplete reports and compare the embedded schema structurally with the documented copy to prevent drift. Version 0.10 adds an optional `locations` array while retaining the primary `location`, making the change backward-compatible within schema 1.4.0.

After repository collection, findings are deterministically ordered by file, rule, and line. A line-level observation is merged into a semantic-call finding only when it has the same file, rule, and cryptographic use and its normalized evidence occurs inside that call fact. Semantic evidence remains primary and all supporting locations are de-duplicated and sorted. Calls beginning on different lines remain distinct; multiple same-rule calls beginning on one line still share the line-level finding identity in schema 1.4.0.

Repository suppressions are loaded from a strict version-1 `.pqcscan-suppressions.json` document after detection and before policy evaluation. Entries match exact rule ID and normalized relative path, with an optional primary line. Owner, justification, and expiry are mandatory; unknown fields, duplicate IDs, expired dates, absolute paths, and root escapes are rejected. Suppressed findings remain in the report, active summary and readiness calculations exclude them, unused entries are exposed, and sensitive-key-material findings bypass suppression matching entirely.

## CryptoDB format

`rules.json` is embedded at build time and contains a semantic version and ordered rules. The detector layer supplies searchable text, evidence kind, confidence, detector ID, and optional normalized facts. Python Tree-sitter blanks comment/docstring nodes without changing offsets, canonicalizes common `as` aliases, and emits normalized multiline call/argument facts at the call's starting line. Evidence retains the exact source spelling. Parse errors, non-cgo, and non-macOS builds use `python-lexical-v1`; other formats use `pattern-fallback`.

CryptoDB 1.5.0 retains the 1.4.0 algorithm evidence and adds PBKDF2, HMAC, general-purpose PRNG, static nonce/IV, and GCM-parameter observations. Optional `context_any` predicates require a matched signal to appear with one reviewed context marker; unrelated simulation PRNG calls and ordinary zeroed buffer allocation therefore do not become security findings. Optional `call_tokens` require an identifier-bounded token followed by an actual call parenthesis, preventing imports, similarly named functions, and `compare_digest` from becoming HMAC operations. The rule `status` remains the PQC dimension for compatibility. `internal/classical` interprets rule IDs, bounded semantic facts, and extracted parameters under a separately versioned profile. Future signed bundle transport does not change the scanner plugin contract.

## Classical and standards policy contract

`classical.Policy.Evaluate(findings, coverage, errorCount)` remains the injection contract and returns an annotated copy plus `ClassicalPosture` and `StandardsPosture`. `classical.ContextualPolicy` additively accepts the report evaluation time; the engine uses it when available and otherwise calls the original interface exactly once. `NISTBaseline` is labeled `SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0`. It infers only bounded `CryptoOperation` values with an explicit confidence and applies narrow generation/signing/verification/encryption/decryption/legacy-read distinctions. Time-sensitive certificate checks are skipped if no evaluation time is supplied rather than consulting ambient time. Aggregate precedence is deterministic: DISALLOWED/RED, then DEPRECATED or LEGACY_USE/YELLOW, then unknown parameters, REVIEW_REQUIRED, errors, or incomplete coverage/GRAY, otherwise GREEN. With no active findings, posture is GRAY. Suppressed findings remain annotated but are excluded from summaries and aggregate decisions.

Report schema 1.4.0 includes optional `classical_posture`, `standards_compliance`, `classical_security`, and `standards` objects. The classical assessment now additively carries `operation` from a closed enum and `operation_confidence`; older 1.4.0 snapshots remain valid. SQLite and PostgreSQL retain these annotations inside immutable report JSON without a relational migration. Scan comparison exposes independent top-level posture changes, and a changed operation/policy annotation makes a stable finding appear in `changed_findings`.

## Organization policy profile registration contract

`policyprofile.Profile` schema 1.0.0 is a bounded, strict, non-executable registration document for platform, regional, industry, and organization authorities. It carries immutable ID/version identity, issuer, advisory/enforced intent, jurisdiction/industry applicability, UTC effective window, HTTPS-or-URN source provenance, exact compatibility allowlists, and 1–1,000 typed rules. Selectors can name only bounded asset types, scanner IDs, CryptoDB rules, algorithm names, and the closed `CryptoOperation` enum. Requirements are a closed enum with typed parameters; unknown JSON fields, arbitrary expressions, regular expressions, invented operations, and ACCEPTABLE-as-violation fail validation.

PostgreSQL migrations 005–007 store full validated JSON and its deterministic algorithm-labelled digest under the tenant/id/version primary key and enforce that the tenant registry contains only an organization issuer matching `organization_id`. New records use SHA3-384. A closed parser verifies legacy SHA-256 and reviewed SHA-384/SHA3-512 values while rejecting unknown names, wrong output sizes, uppercase/non-hex encodings, and silent fallback. Forced RLS applies. The runtime role can INSERT and SELECT only; schema 1.0.0 state is permanently `REGISTERED`. `RegisterPolicyProfile` applies the same publisher boundary before database access, preventing a tenant from impersonating a platform, regional, or industry publisher. It writes one actor audit event, makes exact retries idempotent across digest upgrades, and rejects changed content under an existing identity. `GetPolicyProfile` revalidates stored JSON and recomputes using the stored algorithm before returning it. The authenticated API exposes registration and exact-version read routes to organization administrators only; external authorities require a future trusted signed-publisher path.

Registration does not inject an evaluator, select a job policy, compose profiles, establish precedence, create an exception, or change a report. Those require a later immutable profile-set and deterministic-evaluation contract plus signed distribution and reviewed activation. This prevents a valid-looking uploaded document from silently changing the NIST baseline.

Go uses the standard `go/parser`, `go/ast`, and `go/printer` packages. Comment spans are blanked while preserving line offsets; import aliases are resolved to package names; each call expression becomes a whitespace-normalized semantic fact at its starting line. Invalid/incomplete Go source falls back to `pattern-fallback` at MEDIUM confidence.

Java, JavaScript/JSX, and TypeScript/TSX use pinned official grammars through `go-tree-sitter` when cgo is enabled. A complete syntax tree is required; timeouts and error trees fall back to the portable lexical-semantic adapter. Parsing has a size-scaled 250 ms–3 s deadline. The native walk is iterative, accepts at most 200,000 syntax nodes, 1,024 crypto-relevant calls, and 16 KiB per call fact, and emits facts only for recognized JCA/JCE, Node `crypto`, `jsonwebtoken`, `jose`, or named PQC APIs. Java typed receiver/static-import aliases and JavaScript module aliases are canonicalized. Comment and descriptive-string nodes never become searchable observations. Algorithm-like literals remain in facts for deterministic CryptoDB matching; other string arguments are replaced with `<redacted>`. `CGO_ENABLED=0` retains the MEDIUM-confidence lexical implementation.

C, C++, and C# use pinned official grammars through the same bounded native walker. C/C++ accepts call expressions only from reviewed OpenSSL EVP/SSL/TLS, RSA, EC/ECDSA/ECDH, AES, OQS, and named PQC families. C# accepts invocations and object construction for reviewed `System.Security.Cryptography` types and named PQC APIs. C# `using` aliases, typed locals, and directly inferred crypto locals are canonicalized. C/C++ may propagate a `const char*` into a call only when the complete concatenated value is at most 512 bytes and every cipher/group token matches a strict allowlist; arbitrary values are not propagated. String arguments otherwise use the same redaction policy. Function pointers, macros that hide calls, reflection, complex reassignments, arbitrary wrappers, and dynamic algorithm construction are intentionally outside this local semantic pass.

The offset-preserving lexical comment filter remains the fallback for C, C++, C#, and Rust. A quote-aware line filter handles `#`, `;`, and `!` comment conventions for supported shell, Ruby, YAML, TOML, INI, properties, and OpenSSL-style configuration files. This layer intentionally preserves quoted markers and active directives; repository integration tests assert that comment-only crypto produces no findings.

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

Hosted jobs default to `metadata-only`, whose maximum snippet length is zero. An explicit `bounded` policy permits 1–160 bytes after detector redaction. This transport policy can reduce evidence further but can never authorize private-key material. Workers must apply it before upload.

## Testing strategy

- Table tests for policy precedence and error behavior.
- Synthetic cross-language fixtures for RSA, ECC/ECDSA/ECDH, AES-GCM, ML-KEM, and ML-DSA.
- Native Java, JavaScript, JSX, TypeScript, TSX, C, C++, and C# tests cover aliases, typed receivers, multiline calls, descriptive-string suppression, template/interpolated calls, OpenSSL TLS constants, lookalike rejection, call budgets, secret-canary redaction, invalid syntax, and non-cgo fallback.
- Repository integration test asserting every fixture algorithm is found.
- External five-repository acceptance harness validates status, Python/config coverage, two key-marker findings, and JSON/HTML canary safety.
- Engine contract tests compare complete deterministic report values and cover repository/TLS routing, scanner ordering, coverage merging, suppression policy, ownership immutability, cancellation, invalid requests, and collection/suppression failures. Existing end-to-end CLI tests verify report and SQLite adapter behavior.
- Native Go fuzz targets seed Python and C-style analyzer robustness, marker-first private-key body exclusion, public-PEM parsing, and manifest parsing. Short local campaigns supplement deterministic corpus replays; scheduled CI runs bounded campaigns and race tests. A stable allocation-budget test and benchmark report allocations for a fixed-size source input.
- Execution contract tests validate schemas and documented copies, immutable commit requirements, forbidden clone/path fields, evidence bounds, result/report binding, chronology, strict JSON, and all legal/illegal job transitions. Signed-submission tests additionally cover component tampering, profile downgrade, signer order/substitution, wrong keys and tenant/runner bindings, stale lease attempts, inactive/expired leases, either-key revocation, compatibility rejection, deadline enforcement, exact idempotent retry, randomized re-signing conflicts, and terminal-state replay.
- PostgreSQL tests validate migration ordering/checksums, algorithm-bound signer foreign keys, conditional legacy/hybrid receipt constraints, pre-database input rejection, and—with an explicitly configured disposable test database—concurrent exact-pair leasing, row-level isolation, downgrade rejection, atomic hybrid acceptance, exact retry, and rollback behavior.
- Control-plane tests cover credential validation, authentication failures, admin/runner role confusion, tenant and runner substitution, server-authored jobs, strict JSON/media/body limits, stable profile/signer DTO fields, empty queues, and a full opt-in authenticated hybrid HTTP-to-PostgreSQL lifecycle.
- Worker tests cover no-work behavior, lease/signer authority, exact target materialization, provider identity substitution, symlink containment, cleanup-before-sign/upload, metadata-only and UTF-8-safe bounded evidence, envelope validation, dual-signature verification, durable exact-object retry before new leasing, private outbox permissions/orphan recovery, and redirect-proof bounded HTTP transport.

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

The hosted foundation wraps `internal/engine` with `internal/execution`, `internal/worker`, `internal/controlplane`, and `internal/storage/postgres`. Reusable extraction, worker orchestration/acquisition interfaces, evidence enforcement, exact-object durable retry, authenticated HTTP authorization, signed acceptance, organization-scoped schema, and transactional job leasing/result persistence are separate boundaries. Provider-specific acquisition, production identity/key custody, sandbox enforcement, failure lifecycle, and a deployable worker process remain work. PostgreSQL is the first hosted system of record and leased-job queue; object, queue, secrets, identity, notification, and observability providers remain deploy-time adapters. The offline report remains tenant neutral, while every hosted record and artifact is organization scoped through the signed submission, envelope, and authenticated authorization context.
