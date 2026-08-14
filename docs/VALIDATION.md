# Validation Record

## Unreleased lease-bound repository credential authorization — 2026-08-14

Repository credential contract 2.0 now binds organization, runner, job, lease, attempt, integration, repository, immutable commit, and one cryptographically random 256-bit acquisition capability. Leasing returns the capability once and persists only its SHA3-384 digest. The worker propagates the exact authority; the broker authenticates independently to the control plane and must receive a current authorization before it can issue or return a provider token. Authorization locks authoritative tenant-scoped job/lease state, rejects expired, inactive, cancelled, substituted, legacy, or overused authority, and records secret-free success/denial audit. Provider-token cache entries include the complete lease authority.

Cloud-free `make test-local` verification passes the strict capability/schema suite, mock control-plane authorizer, private Unix broker, mock GitHub issuer, immutable acquisition, and worker lifecycle without GitHub, internet, production identity, or production key custody. The Docker-local PostgreSQL 17 suite passes both storage and authenticated HTTP lifecycles, including digest-only persistence, wrong-capability denial, immediate cancellation denial, bounded use, tenant/role isolation, and the closed credential-broker audit actor. Local and production profiles intentionally share contracts and policy; production replaces static bearer/file/socket adapters with workload identity or mTLS, non-exportable signing, restricted egress, immutable audit, and signed packaging. A provider token delivered before cancellation may remain provider-valid until expiry/revocation. See `LOCAL_AND_PRODUCTION_PROFILES.md` and ADR 0044.

## Unreleased isolated GitHub App credential broker — 2026-08-14

`pqcscan-credential-broker` now exposes the shared closed repository-credential contract on a private Unix socket and implements GitHub App installation-token issuance outside the scanner worker. Strict operator mappings bind each integration/repository ID pair to one installation ID and numeric GitHub repository ID. Every provider request contains exactly one `repository_ids` value and `contents:read`; returned authority must contain exactly that repository and only contents-read plus optional implicit metadata-read. Tokens are opaque, cached only in memory per complete lease authority, refreshed before expiry, and absent from audit, errors, configuration, PostgreSQL, and outboxes.

GitHub App JWT tests verify a 60-second clock-skew allowance, nine-minute expiry, exact issuer, RS256 header, and RSA signature. The evaluation `development_rsa_file` adapter accepts one stable bounded `0600` RSA key and rejects weak, public, symlink, wrong, encrypted, or malformed material. Signer/provider errors are reduced to generic messages. GitHub's mandated RSA App authentication is isolated from target scanning and does not change hybrid ML-DSA-65 plus Ed25519 result signing or any PQC/classical/standards decision.

Mock-provider, handler, command, and full Unix-socket lifecycle tests cover exact request authority, response substitution/broadening, malformed/oversized provider responses, unknown mappings before JWT use, lease-isolated concurrent request coalescing, redirects, API versions, request/media/body/schema limits, excess concurrency, fail-closed audit, socket replacement/permissions/cleanup, strict example configuration, and worker-client-to-broker-to-provider delivery. The suite requires no GitHub account or network access. Post-change verification passed `go test ./...`, focused race-enabled broker/worker tests, cgo-disabled broker/worker tests, `go vet ./...`, `go mod tidy -diff`, all five command builds, secret-pattern checks, and `git diff --check`. Exact active-lease authorization is now complete; production non-exportable App signing, workload identity/mTLS, immutable audit, provider revocation telemetry, restricted egress, and signed packaging remain P0.

## Unreleased governed GitHub API acquisition — 2026-08-14

`pqcscan-worker` now supports a `github_api` repository adapter in addition to `local_git`. Strict configuration maps a governed integration/repository pair to an operator-approved GitHub owner/name; leased jobs still carry no clone URL, provider account, token, permission, or local path. The adapter resolves the exact immutable commit, walks Git trees non-recursively, rejects truncated or substituted objects and special entries, applies operator quotas before blob download, streams only approved blobs into private files, and verifies each blob against its Git object identity. HTTPS is mandatory outside an explicit loopback test mode and provider redirects are never followed.

The new provider-neutral credential contract exposes only a closed contents-read request and an opaque UTC-expiring token. The Unix-socket client validates a private non-symlink socket boundary, uses bounded strict JSON, does not follow redirects, and returns no raw broker errors to the acquisition path. A token is cached only in memory and refreshed near expiry. Tests accept variable token formats and reject whitespace, unreasonable lifetime, non-UTC expiry, unreviewed permission scope, missing/public/non-socket broker paths, credential error leakage, and redirect forwarding. There is no worker interface or configuration field for a GitHub App private key.

Mock GitHub and broker tests cover exact nested materialization, fixed API/auth headers, commit substitution, truncated trees, symlinks, traversal, same-length blob substitution, object-digest verification, quota enforcement before content download, unknown mappings before credential access, rotation, and secret redaction. The mock suite requires no provider account or network access. Post-change verification passed `go test ./...`, race-enabled worker/command tests, cgo-disabled worker/command tests, `go vet ./...`, `go mod tidy -diff`, all four then-existing command builds, strict example-config loading, and `git diff --check`. The separate issuer described above now completes the evaluation path; production identity/custody/audit/egress and packaging remain P0.

## Unreleased supervised worker process — 2026-08-14

`pqcscan-worker` now assembles the existing worker library as a separate controlled-evaluation process. Supervisor tests prove one active cycle, successful/empty-queue behavior, capped exponential error backoff, a consecutive-failure exit gate, bounded jitter, graceful active-cycle completion, cancellation after grace, and a final timeout for an uncooperative dependency. An authenticated loopback integration test builds the complete runtime from strict configuration, rotating private token, development hybrid signer, private workspace/outbox, local repository mapping, HTTP client, and reusable engine, then observes one authenticated empty-queue poll and clean shutdown.

Local-Git tests create real repositories and verify exact immutable commit identity, `0600` extracted files, absent `.git` metadata, unknown mapping/object rejection, symlink rejection, safe path rules, executable resolution, and duplicate configuration rejection. A committed `.gitattributes` rule using `export-ignore` cannot hide its file because materialization reads the NUL-delimited Git tree and exact blobs directly rather than using `git archive`. Ambient Git configuration/environment is removed; links, submodules, special entries, invalid names, traversal, oversized fields, more than 200,000 entries, files over 100 MiB, and more than 1 GiB total fail closed.

Credential/configuration tests cover no-overwrite development bootstrap, exact private modes, loadable ML-DSA-65 and Ed25519 seeds, public-only registration output, rotating bearer-token reads, whitespace/length rejection, unknown JSON fields, unsafe permissions, bounded files, explicit adapter names, secret-free structured lifecycle output, and unsupported-adapter failure. Workspace roots are now required to be private.

Post-change verification passed `go test ./...`, race-enabled worker/command tests, `CGO_ENABLED=0` worker/command tests, `go vet ./...`, `go mod tidy`, builds of `pqcscan`, `pqcscan-api`, `pqcscan-db`, and `pqcscan-worker`, example JSON parsing, and `git diff --check`. No database migration, report schema, scanner rule, or readiness-policy behavior changed.

This proves a deployable local integration slice, not production remote-scanning readiness. Heartbeat/lease renewal, server cancellation, explicit failure/dead-letter states, provider-specific short-lived credentials, workload identity/mTLS, non-exportable KMS/HSM/Vault keys, process/outbox locking, container sandbox quotas, metrics, and signed packaging remain P0. See `WORKER_OPERATIONS.md` and ADR 0038.

## Unreleased immutable asset context and relationship catalog — 2026-08-14

Schema 1.0.0 validation covers immutable versioned asset attribute sets and directed relationships, the 30-type reviewed catalog, deterministic SHA3-384 identity, schema/documentation drift, source/target identity, UTC validity, manual/import provenance, bounded organization-namespaced values, and strict unknown-field rejection. Adversarial tests reject unknown types, self-edges, actor impersonation, reserved or credential-oriented namespaces, private-key markers, nested/executable fields, credential/query-bearing references, multiple JSON values, invalid chronology, and oversized records. API tests prove administrator-only catalog/registration/read boundaries, path/body binding, server-derived tenant/actor authority, and stable `REGISTERED` responses.

PostgreSQL migration 008 and both tagged live lifecycles passed against the local PostgreSQL 17 container on 2026-08-14. The storage lifecycle verified governed same-tenant source/target foreign keys, INSERT/SELECT-only immutable versions, exact retry, changed-content conflict, cross-tenant/default-deny RLS, SHA3-384 digest verification, and actor audit. The authenticated API lifecycle registered and read attributes and a relationship, read the complete catalog, then completed the existing hybrid-signed job path. Randomized-organization cleanup includes relationship rows before governed assets.

Post-change verification passed `go test ./...`, `go test -race ./...`, `go vet ./...`, `go mod tidy -diff`, selected `CGO_ENABLED=0` portability suites, all three command builds, `git diff --check`, migration tests, and tagged live storage/API integration. Asset context remains outside scanner/report/job contracts and cannot change findings, CBOM, coverage, PQC readiness, classical posture, standards decisions, target authorization, scheduling, or notifications. Bounded list/temporal/neighborhood queries, governed bulk imports, customer-defined type lifecycle, and UI graph views remain follow-up work.

## Unreleased immutable policy profile registration — 2026-08-14

Policy profile schema 1.0.0 now represents platform, regional, industry, and organization policies as strict non-executable data. Deterministic validation covers immutable identity, authority, advisory/enforced intent, effective windows, HTTPS/URN provenance, exact compatibility gates, closed operation selectors, typed requirements, rule bounds, duplicate rejection, and algorithm-labelled content digests. New profiles use SHA3-384. Compatibility verification accepts only exact lowercase SHA-256, SHA-384, SHA3-384, or SHA3-512 encodings; unknown, truncated, malformed, uppercase, SHA-1, and MD5 values fail closed. Negative tests also reject unknown executable fields, arbitrary operations, unsafe source URIs, invalid chronology, unsupported outcomes, empty selectors, and parameter-shape confusion. The documented and embedded schemas are structurally identical.

PostgreSQL migrations 005–007 add an immutable tenant-scoped registry with forced row-level security, INSERT/SELECT-only runtime grants, a closed digest constraint, and a database constraint that the organization issuer equals the tenant. Migration 007 evolves the digest constraint without changing the checksums of already-applied migrations. Exact retries preserve the original actor/time and do not duplicate audit, including when a stored legacy SHA-256 digest verifies the same content; changed content under the same ID/version conflicts. The service rejects attempts to impersonate platform, regional, or industry publishers before database access. Reads revalidate JSON and recompute with the stored algorithm. Administrator-only API tests cover authenticated tenant/actor binding, exact-version reads, runner-role rejection, strict JSON, and an explicit `REGISTERED` response with no activation state.

The full package and race-enabled suites, cgo-disabled portability suites, `go vet ./...`, `go mod tidy -diff`, all three binary builds, tagged integration compilation, and live PostgreSQL storage/API lifecycles passed after applying migrations 005–007. Live coverage includes SHA3-384 registration, exact retry, changed-content conflict, cross-tenant denial, RLS default denial, audit ordering, authenticated HTTP registration/read, and cleanup. Registration cannot attach a profile to a job, replace the NIST baseline, evaluate findings, or claim compliance. Profile composition, deterministic evaluation, signed distribution, activation/retirement, exceptions, and job/result binding remain separate required work. ADRs 0035–0036 record this boundary and digest strategy.

## Unreleased operation-aware classical policy — 2026-08-14

The deterministic classical policy now assigns a bounded operation and confidence to each recognized cryptographic observation. It distinguishes new protection from verification, decryption, legacy reads, non-security checksums, KDF use, MAC use, random generation, nonce generation, and certificate validation without accepting target-controlled operation names. The enforced profile is `SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0`; CryptoDB 1.5.0 adds reviewed PBKDF2, HMAC, general-purpose PRNG, static nonce/IV, and GCM-parameter signals. The existing PQC status and quantum-risk values remain independent and unchanged.

The dedicated operation-aware fixture produces exactly six findings: one named SHA-1 checksum, two PBKDF2 uses, one insecure security-token PRNG, one inline static AEAD nonce, and one HMAC-SHA-256 use. The unrelated simulation PRNG is excluded. The result is PQC GREEN, classical RED, and standards RED, with the expected operation annotations in both JSON and HTML.

The complete synthetic repository suite produces 23 findings and remains PQC YELLOW, classical RED, and standards RED. The external five-repository acceptance portfolio remains RED, YELLOW, RED, GRAY, and RED for PQC readiness, with finding totals 16, 30, 26, 0, and 2. Its classical/standards results remain GRAY, GRAY, GRAY, GRAY, and RED. The separate `pqc_test` portfolio produces 45 findings and remains PQC YELLOW, classical RED, and standards RED; its three new PBKDF2 observations are GRAY because their iteration counts are not statically provable. JSON and HTML contain no private-key, PQC-canary, or secret-canary content.

Post-change verification passed the full package and race-enabled suites, cgo-disabled portability suites, `go vet ./...`, `go mod tidy -diff`, builds of `pqcscan`, `pqcscan-db`, and `pqcscan-api`, and `git diff --check`. Certificate and TLS tests verify normalized public-certificate validity and key-usage facts under the engine-supplied report timestamp. Schema tests prove the new operation fields are additive and reject arbitrary operation strings. Deeper interprocedural data flow, protocol-specific nonce/tag semantics, signed policy distribution, and organization overlays remain follow-up work; the current result is a bounded evidence-based assessment, not certification.

## Unreleased independent classical and standards posture — 2026-08-14

The reusable engine now evaluates the same normalized observations in separate PQC-readiness and classical/standards policy paths. CryptoDB 1.4.0 adds DSA, finite-field DH, MD5, SHA-1, DES/TDEA, RC4, AES-ECB, AES-CBC, and legacy TLS evidence. The `NISTBaseline` evaluates recognized RSA/DSA/DH/curve sizes, certificate signatures, negotiated TLS versions, AES modes, PQC algorithms, and marker-only private-key observations under named profile `SP-800-131A-Rev2+FIPS-186-5`. It cannot mutate the existing PQC status or quantum-risk fields.

Focused tests cover RSA-1024/2048/3072 and unknown sizes; P-192/P-256/Ed25519; DH-1024/2048; MD5; general and certificate-signature SHA-1; DES/TDEA/RC4; AES-ECB/CBC/GCM; TLS 1.0/1.3; ML-KEM; possible key containers; suppression exclusion; aggregate precedence; incomplete coverage; and scan errors. Repository fixtures exercise active Go DES/MD5/SHA-1 and Java AES-ECB while existing comment-only tests prevent documentation text from becoming findings. TLS tests verify the new negotiated-protocol observation, and report tests validate additive JSON schema plus independent dark-mode HTML presentation.

An end-to-end scan of `testdata/repositories` generated 17 findings and the expected independent result: PQC YELLOW, classical RED, and NIST-profile RED. DES, MD5, AES-ECB, and SHA-1 appeared in the classical/standards dimensions while retaining their independent PQC values. JSON and HTML contained no private-key, PQC-canary, or secret-canary content.

The external five-repository acceptance portfolio retained its established PQC results: RED, YELLOW, RED, GRAY, and RED. Its independent classical/standards results were GRAY, GRAY, GRAY, GRAY, and RED respectively: the first three contain recognized asymmetric operations without enough static key-size/context evidence for a classical GREEN decision, the fourth contains no cryptographic evidence, and the fifth contains non-suppressible private-key markers. All acceptance and private-key canary checks passed.

The separate `pqc_test` polyglot portfolio produced 41 findings with PQC YELLOW, classical RED, and standards RED. Its active classically RED observations were one MD5 password-hashing call and three marker-only private-key findings. The first real-portfolio pass exposed a false legacy-TLS match because `PROTOCOL_TLSv1` was a prefix of `PROTOCOL_TLSv1_2`; CryptoDB now supports identifier-boundary tokens, and regression plus repeat portfolio tests prove TLS 1.2/1.3 constants are not classified as legacy. No key or secret canary appeared in either report format.

Post-change verification passed `go test ./...`, `go test -race ./...`, the cgo-disabled detector/repository/classical/engine/report/app/execution/worker suites, `go vet ./...`, `go mod tidy -diff`, builds of `pqcscan`, `pqcscan-db`, and `pqcscan-api`, and `git diff --check`. The complete suite includes schema/documentation equality, SQLite/PostgreSQL serialization, signed-envelope, control-plane, worker, and scan-comparison regression coverage. ADR 0033 records the decision and its security consequences.

The current result is an evidence-based posture assessment, not certification. Operation context, dynamic data flow, KDF/RNG parameters, nonce/IV/tag behavior, certificate validity/usage policy, organization overlays, signed policy distribution, and authenticated human approval remain explicit follow-up work.

## Unreleased repository-worker foundation — 2026-08-14

`internal/worker` now binds an authenticated hybrid lease to governed repository acquisition, the reusable deterministic engine, source cleanup, evidence-policy enforcement, result-envelope validation, hybrid signing, durable exact-object retry, strict HTTP upload, and authoritative receipt validation. Provider credentials and private keys remain behind separate interfaces and never enter a job, report, outbox, log, or control-plane database. The implementation is a shared library boundary rather than a deployable runner process.

Deterministic tests cover no-work behavior; lease, runner, mode, deadline, and signer-pair authority; exact repository/commit acquisition; provider identity substitution; symlink-root and cleanup containment; cleanup before signing/upload; metadata-only redaction and UTF-8-safe bounded evidence; envelope and dual-signature verification; persistence before upload; byte-equivalent retry before leasing new work; private bounded outbox files, safe orphan cleanup, mismatched/public/symlink entry rejection; HTTPS/loopback rules; redirect refusal; bearer/JSON headers; response limits; and strict lease/result response contracts.

Post-change verification passed `go test ./...`, `go test -race ./...`, `CGO_ENABLED=0` tests for detector, repository, engine, execution, worker, and app packages, `go vet ./...`, builds of `pqcscan`, `pqcscan-db`, and `pqcscan-api`, `go mod tidy -diff`, and `git diff --check`. No dependency, report schema, readiness-policy, CLI, API-server, or database migration change was introduced.

This does not authorize production remote scanning. A supervised worker process, real integration resolver with short-lived scoped credentials and independent immutable-commit verification, workload identity/mTLS, non-exportable KMS/HSM/Vault signing, encrypted outbox/dead-letter operations, heartbeat/cancellation/failure reporting, sandbox/resource/egress enforcement, observability, and signed packaging remain required. See ADR 0032.

## Unreleased lease-bound hybrid result acceptance — 2026-08-14

The organization-scoped runner-key registry accepts only algorithm-bound public verification keys: 32-byte Ed25519 and 1,952-byte ML-DSA-65 encodings. New leases now require the authenticated runner to name an exact distinct ordered pair under profile `ML-DSA-65+Ed25519-v1`. The control plane verifies both registrations and validity windows, stores the profile and IDs on the lease, and PostgreSQL migration 004 independently binds each ID to its required algorithm with generated columns and composite foreign keys.

`POST /v1/runner/results/hybrid` parses strict submission schema 1.1.0. Deterministic acceptance reloads the authoritative job, lease, exact key pair, and receipt, then requires both signatures and every tenant, runner, job, target, ruleset, policy, evidence, version, chronology, and idempotency binding. The serializable PostgreSQL transaction commits the full dual-signed submission, immutable report/envelope, signer-bound receipt, closed lease, terminal state, and audit event together. The Ed25519-only endpoint remains only for pre-migration legacy leases; it cannot accept a new hybrid lease.

Unit and live tests cover both algorithms, wrong sizes, private-key rejection, rotation/revocation, profile downgrade, signer order and substitution, either component tamper, either-key revocation, tenant/runner authority rejection, randomized ML-DSA re-signing under a reused idempotency key, exact retry after terminal transition, database rollback, RLS, and concurrent exact-pair leasing. The live PostgreSQL 17 migration and both storage/API lifecycles passed on 2026-08-14. Production workload identity/mTLS and a deployable worker remain required; the current static-token and local key-custody adapters are evaluation-only.

## Scanner v0.24.0 authenticated control-plane HTTP boundary — 2026-08-10

The new standard-library HTTP service is covered by deterministic tests for credential-file permissions and schema, hashed static-token authentication, missing/invalid credentials, admin-versus-runner role confusion, untrusted tenant-field rejection, server-authored organization/actor/job fields, governed asset snapshots, runner identity binding, cross-tenant and cross-runner result rejection before storage, strict content type/JSON/trailing-value handling, body limits, stable snake_case response DTOs, and empty queue behavior.

The opt-in PostgreSQL test target now also runs a complete authenticated HTTP lifecycle: organization provisioning, asset governance, public runner-key registration, server-authored job creation, authenticated leasing, signed result acceptance, exact duplicate receipt, and ordered actor-bound audit actions. Static bearer tokens remain explicitly local-only; successful tests do not satisfy production OIDC, mTLS/workload identity, rate limiting, secrets rotation, observability, or deployment TLS requirements.

Post-change verification includes the full package, race, vet, CGO-disabled, formatting, module, build, and live PostgreSQL gates listed below. The local scanner/report schema/readiness behavior remains unchanged.

## Scanner v0.23.0 PostgreSQL control-plane persistence — 2026-08-10

`internal/storage/postgres` now provides the hosted persistence boundary for organizations, governed assets and owner snapshots, immutable scan jobs, registered runner public keys, versioned leases, full signed submissions, immutable result/report documents, idempotency receipts, and audit events. Every business table has forced row-level security based on transaction-local organization context, and composite keys prevent cross-organization relationships. The restricted runtime role receives only explicit DML/sequence grants and cannot access migration history or inherit future-table permissions.

Embedded migrations are ordered, SHA-256-checksummed, serialized with a PostgreSQL advisory lock, and applied transactionally by `pqcscan-db migrate`. The development bootstrap creates separate administrative/runtime roles and applies every migration. Leasing requires an active registered runner key and compatible runner version, uses `FOR UPDATE SKIP LOCKED`, permits one active lease per job, increments attempts, and caps expiry at the job deadline. The shared transaction boundary retries only serialization (`40001`) and deadlock-victim (`40P01`) aborts with a four-attempt ceiling.

Signed-result acceptance locks and reloads authoritative job, lease, key, and receipt state before invoking the deterministic v0.22 validator. New acceptance commits the complete signed submission, envelope/report, unique receipt, inactive lease, terminal job state, and audit event together; exact retries return the durable original receipt. Runner private keys remain outside PostgreSQL and every report/job/log boundary.

The Docker-backed integration test passed against PostgreSQL 17 after exercising default-deny RLS, organization/asset/job/public-key creation, tampered-signature rollback with the job and lease still active, successful atomic acceptance, retained signature JSON, exact idempotent retry, randomized organization cleanup, and two concurrent lease requests. The concurrency run initially exposed SQLSTATE `40001`; bounded transaction retry was added and the repeated live test passed. Bootstrap testing also exposed a missing runtime role/grant path in the existing development volume; migration 002 now applies explicit runtime grants and bootstrap iterates all migrations.

Local verification passed the full package suite, full race-enabled suite, cgo-disabled detector/repository/engine/execution/app/PostgreSQL suites, tagged integration-test compilation, full `go vet`, `go mod tidy -diff`, both binaries, shell syntax validation, Compose configuration validation, and `git diff --check`. The report schema and readiness behavior remain unchanged. Authenticated API/UI routes, workload identity or mTLS, deployable managed/connector/CI workers, KMS-backed runner private keys, production TLS/backup/HA controls, and signed production packaging remain required before enabling remote submission outside development.

## Scanner v0.22.0 signed result acceptance — 2026-08-10

`internal/execution` now includes strict `ResultSubmission` schema 1.0.0, deterministic Ed25519 claim signing, and a pure acceptance decision over authoritative job, lease, runner-key, compatibility, server-time, and prior-receipt state. Documented and embedded submission schemas match structurally. Tests prove signature coverage of envelope and idempotency claims; reject unknown credential fields, wrong public keys, cross-organization key bindings, wrong runner/lease identity, superseded attempts, inactive/expired leases, revoked keys, incompatible result/report/runner versions, terminal jobs, and chronology beyond the lease or job deadline; and return the original server receipt for exact retries while rejecting changed content under the same idempotency key.

Post-change verification passed `go test ./...`, `go test -race ./...`, `go vet ./...`, `go mod tidy -diff`, and `git diff --check`. The cgo-disabled detector, repository, engine, execution, and app suites passed. No new runtime dependency was introduced; signing and verification use the Go standard library.

The external five-repository portfolio remained RED, YELLOW, RED, GRAY, and RED, with both JSON and HTML private-key canary checks clean. The independent `pqc_test` portfolio remained YELLOW with 36 findings, 46 discovered files, 30 source files analyzed, four manifests analyzed, 12 intentionally ignored files, zero unsupported files, and zero source failures. Its report identifies tool version 0.22.0 and retains report schema 1.4.0.

This validation covers deterministic acceptance semantics, not a deployed ingestion service. Remote submission remains disabled until the PostgreSQL control plane atomically persists the unique idempotency receipt, immutable result, and terminal transition under the current lease/job version; runner enrollment, workload identity/mTLS, KMS-backed private keys, and revocation distribution are also required. Ed25519 is explicitly an initial authentication profile rather than a quantum-resistant claim; ADR 0027 records the ML-DSA/hybrid migration requirement.

## Scanner v0.21.0 reusable engine extraction — 2026-08-10

Repository and TLS orchestration now run through `internal/engine`, while CLI validation, local JSON/HTML publication, and SQLite persistence remain in `internal/app`. Contract tests use injected scanners, suppression loader, and clock to compare the complete normalized repository report; they also cover unsupported scanner routing, ordered aggregation, coverage/extension merging, caller asset/owner immutability, hybrid TLS conclusions, structured collection failures, terminal cancellation, malformed engine requests, missing dependencies, and suppression-load failures.

Post-change verification passed `go test ./...`, `go test -race ./...`, `go vet ./...`, `go mod tidy -diff`, and `git diff --check`. The cgo-disabled detector, repository, engine, execution, and app suites passed, confirming the portable lexical fallback path still composes through the engine.

The external five-repository portfolio remained RED, YELLOW, RED, GRAY, and RED, and both JSON and HTML private-key canary checks remained clean. The independent `pqc_test` portfolio remained YELLOW with 36 findings, 46 discovered files, 30 source files analyzed, four manifests analyzed, 12 intentionally ignored files, zero unsupported files, and zero source failures. Its generated report identifies tool version 0.21.0 and retains report schema 1.4.0.

This release creates the local execution seam required by managed, connector, and CI workers. It does not yet bind `ScanJob` to repository acquisition or authenticate `ScanResultEnvelope`; lease, replay, workload identity, and compatibility design remain the next architecture item.

## Scanner v0.20.0 native C/C++ OpenSSL and C#/.NET semantics — 2026-08-09

The full package suite, full race-enabled suite, `go vet ./...`, and `CGO_ENABLED=0` detector/repository/execution suites passed with pinned C 0.23.4, C++ 0.23.4, and C# 0.23.5 grammars. Native regression tests cover OpenSSL EVP key generation, provider AES-GCM, SSL/TLS cipher and group configuration, C/C++ headers, C# factory calls, object construction, typed and inferred locals, `using` aliases, active sign/derive operations, interpolated calls, unrelated lookalikes, invalid syntax, parser budgets, non-cgo fallback, and secret-canary redaction.

The C-style fuzz campaign now seeds C, C++, headers, and C# alongside Java/JavaScript/TypeScript. A 10-second run completed approximately 202,000 executions without a crash or invariant failure. Strict algorithm-list tests retain bounded colon-separated cipher/group values but reject a mixed list containing a secret canary. C constant propagation accepts only complete concatenated `const char*` values that pass this allowlist; arbitrary strings remain unresolved and do not enter semantic facts.

The external five-repository portfolio remained RED, YELLOW, RED, GRAY, and RED with finding totals 16, 30, 22, 0, and 2. The repo3 differential from v0.18 replaced lexical C/.NET provenance with native HIGH-confidence facts and added exactly three previously unreported active operations: C# RSA signing, ECDSA signing, and ECDH key derivation. No comments, declarations, or descriptive strings were added. JSON and HTML private-key canaries remained clean.

The independent `pqc_test` portfolio remained YELLOW with complete candidate-file coverage and 36 findings. Its detector mix included four native C and eight native C# findings. A previous five-line standalone TLS cipher-string cluster became two call-bound facts on the actual `SSL_CTX_set_cipher_list` invocation, while newly recognized C# sign/derive operations remained distinct. Coverage stayed at 46 discovered files, 30 source files analyzed, four manifests analyzed, 12 intentionally ignored files, zero unsupported/source/manifest/certificate failures, and three safely ignored non-certificate PEM candidates.

## Scanner v0.19.0 web-ready execution foundation — 2026-08-09

The scanner-first product principles, portable SaaS/dedicated/BYOC/on-premises/air-gapped deployment architecture, and ADRs 0023–0024 were reviewed against the original design brief. The resulting boundary retains the standalone CLI, normalized CBOM/report, deterministic readiness engine, private-key prohibition, PostgreSQL-before-graph strategy, and the rule that AI cannot set or override readiness.

`ScanJob` and `ScanResultEnvelope` schema 1.0.0 tests passed for managed, connector, CI, repository, and TLS contract shapes. Negative tests reject mutable/non-hex repository targets, unknown clone URL/local-path fields, mismatched asset/target kinds, invalid deadlines, non-allowlisted TLS endpoints, excess evidence, mismatched job/organization/asset/owner/platform/runner/rules/policy/commit bindings, invalid chronology, report schema violations, illegal job-state transitions, and documented/embedded schema drift. Metadata-only results reject source evidence; bounded mode enforces the requested maximum through the hard 160-byte ceiling.

Post-change verification passed the full package suite, the full race-enabled package suite, `CGO_ENABLED=0` detector/repository/execution tests, `go vet ./...`, `go mod tidy -diff`, and `git diff --check`. The contracts are intentionally not wired to the CLI or a remote API yet; reusable engine extraction and authenticated/replay-safe result transport remain explicit follow-up work.

## Scanner v0.18.0 native Java/JavaScript/TypeScript semantics — 2026-08-09

The full package suite, full race-enabled suite, `CGO_ENABLED=0` detector/repository suite, and `go vet ./...` passed with pinned Java, JavaScript/JSX, and TypeScript/TSX grammars. Native regression tests cover JCA/JCE typed receivers and static imports, ES-module and CommonJS Node `crypto` aliases, `jsonwebtoken` binding, TypeScript types, JSX/TSX, template interpolation, descriptive strings and unrelated-call suppression, invalid-source fallback, AST/call/fact budgets, size-scaled parse deadlines, and non-algorithm secret-canary redaction.

Five 10-second fuzz campaigns completed without failures: approximately 239,000 Python analyzer executions, 224,000 C-style/native analyzer executions, 871,000 repository private-key executions, 229,000 public-PEM executions, and 1.54 million manifest-parser executions. The initial native campaign exposed workers spending several seconds on pathological 64 KiB syntax; the adapter now applies a source-size-scaled 250 ms–3 s parser deadline, and the repeated campaign sustained progress through roughly 224,000 executions.

The external portfolio remained RED, YELLOW, RED, GRAY, and RED with finding totals 16, 30, 19, 0, and 2. JSON and HTML private-key canaries remained clean. A v0.17 differential proved active JCA/JCE, Node crypto, and JWT operations were retained. Removed observations were imports, method declarations, PQC enum declarations, and a descriptive stub return; simple Java receiver typing restored active parameter-initialization facts. The independent `pqc_test` portfolio remained YELLOW and moved from 39 to 35 findings, with JWT scope and expiry strings rendered as `<redacted>` while `RS256` remained available for deterministic matching. Its coverage remained 46 discovered files, 30 source files analyzed, four manifests analyzed, 12 intentionally ignored files, zero unsupported/source/manifest/certificate failures, and three non-certificate PEM candidates safely ignored. Output directory and artifact modes were reverified as `0700` and `0600`.

## Scanner v0.17.0 manifest inventory and decision-trust hardening — 2026-08-09

The full package suite, full race-enabled suite, and `go vet ./...` passed after manifest inventory and hardening. Dedicated regression tests cover bounded manifest reads, malformed structured manifests, escaping symlinks, exact catalog matching, streaming public-PEM parsing, malformed public certificates, automatic DER rejection, private-key canaries, private atomic report modes, overwrite refusal, SQLite database/WAL/shared-memory permissions, typo history paths, case-conflicting asset IDs, governed persisted repositories, and comparison target, chronology, and finding-ID validation.

Four 10-second fuzz campaigns exercised Python detection, repository private-key evidence, public-PEM parsing, and every manifest parser entry point. The run completed approximately 88,000 detector, 121,000 repository, 288,000 certificate, and 186,000 manifest executions without a failure.

The five-repository external portfolio continued to produce RED, YELLOW, RED, GRAY, and RED respectively, and its JSON/HTML canaries contained no private-key material. The independent `pqc_test` portfolio produced YELLOW with 39 findings, 46 discovered files, 30 source files analyzed, four manifests analyzed, 12 intentionally ignored files, zero unsupported/source/manifest/certificate failures, and three non-certificate PEM candidates safely ignored. Output directory and artifact modes were verified as `0700` and `0600`.

## Scanner v0.7.0 schema, fuzzing, and Go AST — 2026-08-09

All packages and the five-repository portfolio passed after enabling pre-write Draft 2020-12 validation. A negative schema test rejected a report containing only `schema_version`, and the documented/embedded schema equality test passed. The Python analyzer fuzz campaign executed 169,814 cases in approximately four seconds. The initial private-key fuzz oracle produced a false alarm for minimized body `"0"` because that character occurs naturally in IDs/versions; the oracle was corrected to inject a SHA-256-derived unique canary. The minimized regression then passed, followed by 235,405 private-key fuzz executions without canary leakage. Go AST tests verified comment suppression, aliased `crypto/rsa` normalization, and argument-bearing call facts. Non-cgo fallback tests and JSON/HTML key-canary checks remained clean.

## Scanner v0.6.0 ownership, call facts, and bounds — 2026-08-09

All Go packages, cgo Tree-sitter tests, non-cgo fallback tests, and the five-repository portfolio passed. A multiline aliased RSA call produced node-derived facts containing the canonical call and `key_size=2048`. Asset/owner CLI integration serialized a stable asset ID, display name, owner name, valid email, and team; malformed email was rejected. Binary NUL input and a file exceeding 2 MiB produced structured failures and no findings. Existing root-containment and private-key JSON/HTML canary tests remained clean.

## Scanner v0.5.0 semantic facts and containment — 2026-08-09

All Go packages and the five-repository acceptance suite passed. A Tree-sitter fixture using `rsa as r` produced one RSA finding whose displayed evidence retained `r.generate_private_key` while `semantic_facts` contained the canonical `rsa.generate_private_key` spelling. A filesystem fixture created an `escape.py` symlink pointing outside the target root; the scanner returned no findings from that file, recorded one structured escape error, and counted the file as failed coverage. Existing portfolio statuses and both key-canary checks remained unchanged.

## Scanner v0.4.0 Tree-sitter acceptance — 2026-08-09

Tree-sitter CLI/runtime 0.26.12 and Python grammar 0.25.0 were verified. All Go packages passed with cgo enabled, and detector/repository packages also passed with `CGO_ENABLED=0`, exercising the lexical fallback build. The five-repository acceptance suite passed with statuses RED, YELLOW, RED, GRAY, and RED. Detector attribution was: Repo 1, 16 Tree-sitter Python findings; Repo 2, 15 Tree-sitter Python and 22 fallback findings; Repo 3, two Tree-sitter Python and 17 fallback findings; Repo 5, two key-header findings. Both JSON and HTML key-canary checks passed.

The Tree-sitter unit fixture verifies removal of a module docstring and comment while retaining a multiline RSA call. Version 0.4 is syntax-tree-backed filtering, not yet full AST fact extraction or alias resolution.

## Scanner v0.3.0 semantic-detector acceptance — 2026-08-08

All Go tests and the five-repository portfolio passed after introducing the detector adapter and `python-lexical-v1`. Statuses remained RED, YELLOW, RED, GRAY, and RED respectively. Finding totals were 16, 37, 19, 0, and 2. Repo 1 now reports 16 HIGH-confidence Python code findings and no Python docstring/comment findings. Repo 2 contains 15 Python lexical findings and 22 explicitly labeled pattern-fallback findings. Repo 3 includes two Python lexical findings and 17 fallback findings. Both private-key canary checks remain clean.

The acceptance harness now asserts that Repo 1 Python findings use the semantic adapter and rejects known descriptive-comment evidence. Tree-sitter is not installed in the current development environment, so v0.3 establishes the replaceable analyzer boundary and a dependency-free lexical implementation rather than claiming full AST parsing.

## Scanner v0.2.0 acceptance — 2026-08-08

Environment: Go 1.26.5 on macOS arm64. Commands:

```sh
make test
make portfolio-test PORTFOLIO=/Users/felixadusei/Development/AI_Engineering/Claude/DataAnnotation/pqc-test-portfolio
```

All Go unit/integration packages passed. The external portfolio produced:

| Repository | Status | Findings | Discovered | Scanned | Deliberately skipped | Unsupported | Failed |
|---|---:|---:|---:|---:|---:|---:|---:|
| `repo1-auth-service` | RED | 16 | 13 | 10 | 3 | 0 | 0 |
| `repo2-mixed-crypto` | YELLOW | 39 | 14 | 11 | 3 | 0 | 0 |
| `repo3-polyglot-services` | RED | 19 | 13 | 9 | 4 | 0 | 0 |
| `repo4-crud-no-crypto` | GRAY | 0 | 5 | 2 | 3 | 0 | 0 |
| `repo5-key-canary` | RED | 2 | 6 | 3 | 3 | 0 | 0 |

Acceptance assertions also confirmed:

- Repo 2 findings include both `config/nginx.conf` and `config/openssl.cnf`.
- Repo 3 findings include `python-service/app.py` along with Go, Java, C, and .NET services.
- Repo 5 contains exactly two `sensitive-key-material` marker findings.
- The portfolio canary verifier found no token or encoded key body in JSON or HTML.
- Repo 4 remained GRAY and did not misclassify SQL `PRIMARY KEY` text.

## Interpretation

This validates the deterministic pipeline and the explicitly represented portfolio signals. It does not prove semantic completeness. Version 0.2 still uses substring matching, so comments and descriptive strings can create duplicate or non-executable observations, aliases can evade detection, and confidence remains MEDIUM except for exact key headers. Tree-sitter/AST detectors, symlink-boundary enforcement, parser fuzzing, and certificate/TLS implementations remain required before production compliance use.
