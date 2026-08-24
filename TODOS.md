# Development TODOs

This is the maintained execution queue. `BACKLOG.md` contains the longer product backlog; this file records the intended build order and acceptance gates.

The discussions on enterprise policy management, cryptographic stores, standard-format interoperability, and complete product crypto agility are retained as stable backlog items `PQC-026` through `PQC-041`. They are planned work, not the current execution edge, and must not be marked complete through a contract, mock, or partial adapter alone.

## Completed baseline

- [x] v0.1 executable Go CLI, repository scanner, CryptoDB, CBOM, JSON/HTML reports
- [x] v0.2 coverage-aware status, expanded polyglot/config rules, safe key markers
- [x] Five-repository acceptance suite with JSON/HTML private-key canaries
- [x] v0.3 detector adapter, Python syntax-aware lexical classification, detector provenance
- [x] v0.4 Tree-sitter Python parsing for syntax filtering, with lexical fallback
- [x] v0.5 Python alias canonicalization and repository symlink containment
- [x] v0.6 Tree-sitter call/argument facts, owner metadata, and bounded scanning
- [x] v0.7 enforced JSON Schema, fuzz canaries, and Go AST semantic detection
- [x] v0.8 evidence-safety CI budgets and opaque key-container handling
- [x] v0.9.1 Java/JavaScript semantic groundwork and cross-language comment suppression
- [x] v0.10–v0.17 deduplication, suppressions, certificate/TLS posture, dark mode, SQLite history, comparisons, manifest inventory, and decision-trust hardening
- [x] v0.18 native Java/JavaScript/TypeScript Tree-sitter adapters with bounded, redacted semantic facts and lexical fallback
- [x] v0.19 foundation: non-drift product principles, portable deployment architecture, strict scan job/result envelopes, and state-machine/schema tests
- [x] v0.20 native C/C++ OpenSSL and C#/.NET Tree-sitter adapters with bounded redaction, safe constant propagation, and lexical fallback
- [x] v0.21 reusable repository/TLS engine with injected collection dependencies and clock, while preserving CLI/report/history behavior
- [x] v0.22 signed result submissions with tenant-scoped leases, registered runner keys, compatibility gates, server receipts, and deterministic replay/idempotency decisions
- [x] v0.23 PostgreSQL control-plane persistence with schema/RLS, checksummed migrations, registered-runner leasing, atomic result/receipt transitions, runtime grants, transaction retries, and live integration coverage
- [x] Unreleased worker-adapter foundation with governed repository acquisition, reusable-engine orchestration, evidence-policy enforcement, hybrid key-custody interface, strict HTTP lease/upload client, and exact signed-object durable outbox
- [x] Unreleased deployable-worker first slice with one-job supervision, bounded jitter/backoff and shutdown, private rotating credentials, secret-safe lifecycle events, and allowlisted immutable local-Git acquisition
- [x] Unreleased independent classical-security and named-standards posture: CryptoDB 1.4.0 weak-algorithm evidence, injected NIST baseline, RSA/DSA/DH/curve strength, certificate signatures, negotiated TLS version, additive JSON/HTML/CLI output, history comparison, synthetic fixtures, and fail-closed tests
- [x] Unreleased external evidence ingestion foundation: explicit native-versus-import provenance, strict digest-bound envelope, reviewed PQCScan/SARIF/CycloneDX adapters, fail-closed imported posture, normalized-only tenant storage, immutable audit, authenticated API, schema/adversarial/live PostgreSQL tests, and ADR 0039
- [x] Unreleased worker lease lifecycle: authenticated renewal, administrator cancellation delivery, closed secret-safe failure codes, deterministic retry/failed/dead-letter transitions, supervisor events, tenant RLS/audit, and live API/PostgreSQL coverage
- [x] Unreleased worker resource-hardening foundation: operator runtime/workspace/outbox quotas, generic provider-output inspection, paired runtime-limit classification, minimal secret-safe API/worker probes, and hardened evaluation container profile
- [x] Unreleased lease-bound repository credential authorization: memory-only 256-bit acquisition capability, SHA3-384 digest-only storage, exact tenant/runner/job/lease/attempt/target redemption, cancellation and expiry enforcement, bounded use, lease-isolated provider cache, secret-free audit, and cloud-free plus Docker-local tests
- [x] Review-first AWS development-account baseline: parameterized USD 20 monthly budget, actual and forecast notifications, retained private CloudTrail storage, multi-region management-event logging, log-file validation, cloud-free guardrail tests, and explicit no-deploy/no-paid-security-service boundaries
- [x] Cloud-free continuous-discovery contract foundation: authenticate-before-normalize repository events, strict tenant-bound observations, immutable repository/ref/commit identity, SHA3-384 content/state identity, exact replay idempotency, changed replay/out-of-order/equal-time conflict rejection, deterministic `NEW`/`CHANGED`/`UNCHANGED`, bounded simulation ledger, and adversarial/fuzz coverage
- [x] Durable continuous-discovery foundation: forced-RLS immutable PostgreSQL observations, persisted digest verification, tenant/asset concurrency serialization, exact replay and chronology enforcement, and atomic immutable `PENDING` scan intents for `NEW`/`CHANGED` only, with Docker-local integration coverage
- [x] Versioned governance and drift-control foundation: project charter, canonical status and traceability, Current Architecture V3, decomposed qualification TODOs, mandatory repository guidance, two repository-local workflow skills, and an automated CI/Make governance gate
- [x] Governed scan-intent dispatch: append-only asset dispatch configuration, exact repository authority, current owner and active compatible policy resolution, immutable deterministic jobs/outcomes, SHA3-384 duplicate suppression, fixed closed rejection, forced RLS, and cloud-free plus Docker-local qualification tests
- [x] Authenticated discovery ingress code and adversarial coverage: GitHub HMAC-SHA-256 verification, operator mapping, strict bounded HTTP intake, authenticated-only rate quotas, backpressure, fixed responses, and secret-safe aggregate counters
- [x] Dispatch recovery local qualification: migration 017, deterministic capped backoff, append-only attempts, automatic failure recovery, immutable dead letter, RLS, scheduling, and authenticated lifecycle passed against disposable PostgreSQL 17
- [x] Scheduled discovery visibility implementation: immutable administrator cadence/scope configuration, deterministic AWAITING/CURRENT/STALE/MISSING evaluation, explicit terminal retirement, retirement-safe intake/dispatch, migration 018, API routes, and cloud-free adversarial/race tests
- [x] Scheduled discovery visibility local qualification: migration 018, transition, recovery, retirement, pending-intent rejection, RLS, immutability, governed dispatch, and authenticated API lifecycles passed against disposable PostgreSQL 17

## Current next queue

- [x] **P0: Operation-aware classical-policy baseline.** Bounded operation/confidence annotations distinguish generation, signing, verification, encryption, decryption, and legacy reads. CryptoDB 1.5.0 adds context-gated PBKDF2, RNG, HMAC, GCM tag, static nonce/IV, and certificate validity/usage evidence; ambiguity fails to review and PQC status remains independent.
- [x] **P0: Organization policy profile contract.** Strict non-executable schema 1.0.0, immutable IDs/versions, closed crypto-agile digests with SHA3-384 issuance and SHA-256 legacy verification, typed thresholds, effective dates, advisory/enforced intent, compatibility gates, tenant-scoped registration/read API, forced-RLS persistence, and actor audit are complete. Profiles remain registration-only and cannot affect scans.
- [x] **P0: Extensible asset relationship contract.** Immutable versioned `organization.*` asset attributes and 30 reviewed typed directed relationships are now separate from scanner findings, with strict schemas, same-tenant referential integrity, provenance, validity windows, SHA3-384 identity, forced RLS, actor audit, catalog/read APIs, and no dynamic query/execution behavior. Governed customer-defined type registration remains a later extension.
- [x] **P0: Production-worker executable and security foundation.** Supervision, durable retry, local immutable-Git and governed GitHub API acquisition, isolated lease-authorized GitHub App token issuance, lease lifecycle, resource quotas, generic workspace inspection, minimal probes, hardened evaluation container, fail-closed Kubernetes sandbox/default-deny egress, keyless multi-architecture release, `v0.25.0`, local Cosign v3 admission, TLS 1.3 mTLS, certificate/trust hot reload, Unix peer identity, provider-neutral custody, AWS/Google result-signing adapters, and split Kubernetes/OpenShift Helm packaging are built and locally tested.
- [ ] **P0: Enforce complete product crypto agility (`PQC-041`).** Every PQCScan cryptographic use must remain registered, algorithm-labelled, versioned, authority-bound, replaceable through an explicit seam, downgrade-resistant, and covered by a migration/deprecation plan without tenant selection or fallback.
  - [x] Add the executable use-case/algorithm catalog, source-import coverage gate, human contract, ADR 0087, threat/traceability mapping, and `make test-governance` enforcement.
  - [ ] Replace `certificate_sha384` with a backward-compatible algorithm-labelled workload-enrollment schema and retain bounded dual-read/dual-publish rollout evidence.
  - [ ] Add versioned workload certificate/transport successor profiles with issuer, overlap, revocation, downgrade, platform, and retirement qualification.
  - [ ] Add explicit deprecation/activation operations and retained evidence for result, digest, provider-protocol, Git-object, release, and public-evidence profile changes.
- [ ] **P0: Production identity and approved runtime custody integration.** Integrate approved user OIDC/SAML, workload issuer/enrollment, sign-only App custody with controlled import/escrow, non-exportable TLS custody, portable on-premises result custody, key/provider/identity revocation telemetry, and immutable identity/audit correlation. Development file adapters remain evaluation only and no secure-provider fallback is permitted.
  - [x] Add shared broker custody selection and the imported-key AWS KMS RS256 adapter with exact Region/ARN/GitHub fingerprint, EXTERNAL/non-expiring metadata, DIGEST/algorithm policy, local verification, no credential/private-key fields, no fallback, review-first CloudFormation, cloud-free/live gates, and ADR 0090.
  - [x] Retain a review-only AWS CREATE change set with exact distinct runtime/importer roles, RSA-2048, one planned KMS key, no validation errors, `REVIEW_IN_PROGRESS`, and zero provisioned resources.
  - [ ] Approve and retain the external GitHub-key import/escrow ceremony, live AWS workload policy, CloudTrail/GitHub correlation, two-key rotation/revocation/reimport, restricted egress, outage/recovery and independent production approval.
- [ ] **P0: Live managed signing-provider qualification.** Execute the authorized AWS and Google Cloud gates and retain least-privilege denial, throttling, disabled/revoked/wrong-region-or-version, rotation, audit-correlation, latency, quota, and cost evidence. Cloud-free conformance remains the ordinary gate.
- [ ] **P0: Live Kubernetes and OpenShift qualification.** Qualify RuntimeClass, SCC, CNI enforcement, encrypted storage, exact DNS/control-plane/provider/KMS/CA egress, signature-controller HA, upgrade/recovery, shutdown, and air-gap trust for each supported profile.
- [ ] **P0: Production operations and release approval.** Add authenticated observability, SLO/alert and recovery evidence, durable audit export/correlation, production-controller distribution, and independent production release approval. Preserve `make test-local`, `make test-signing-custody`, `make test-deployment-policy`, `make test-helm-package`, `make test-release-policy`, and Docker-local PostgreSQL as release gates.
  - [x] Add a master production-qualification plan, restricted evidence template, explicit stop/requalification rules, and executable future runbooks for Vault, GitHub, Kubernetes/OpenShift, PostgreSQL HA, workload PKI/external CAs, OIDC/SAML, and air-gapped deployment.
  - [ ] Execute and approve those runbooks against each exact production-representative provider/platform profile; prepared documentation is not qualification evidence.
  - [x] Separate collector/controller minimal images, identifier-free collector probes, strict two-replica Helm packaging, disruption budgets, topology spread, CSI enrollment handoff, immutable-digest/role closure, and default-deny network policy are built and locally render-qualified.
  - [x] Add tag-only role-bound controller/collector build, SBOM/provenance, keyless signing and independent verification contracts plus separate fail-closed admission policies.
  - [x] Approve the discovery release environment and publish plus independently verify the `v0.31.0` controller and collector immutable digests.
  - [x] Retain live local Kubernetes positive admission of both exact discovery digests, per-role unavailable-digest denial, and unrelated-repository denial using ephemeral read-only registry authority.
  - [x] Add an executable TLS 1.3 collector broker that accepts only exact enrolled repository-collector peers and binds certificate tenant/collector to immutable run authority before redemption.
  - [x] Install and live-verify a digest-pinned Secrets Store CSI Driver 1.6.0 core on Docker Desktop with rotation enabled, Kubernetes Secret synchronization disabled, no provider token requests, and no provider or identity material.
  - [ ] Complete cloud-free workload enrollment and lifecycle qualification with separate short-lived controller, collector, and broker identities plus renewal, revocation, role-confusion, and failure evidence.
    - [x] Select node-generated cert-manager CSI; pin and locally qualify cert-manager v1.20.3 plus CSI v0.16.0 on all Docker Desktop nodes with automatic approval disabled and no issuer or identity material.
    - [x] Add a strict cert-manager CSI workload-chart mode and explicit role-bound request-policy contract without Kubernetes Secret key storage.
    - [x] Pin and locally qualify approver-policy v0.27.0 with exact cert-manager signer authority, two replicas, exact-role approval, cross-role denial, and no issued certificate or persisted key.
    - [x] Connect a digest-pinned external local Vault PKI signer and retain two fresh issuances, public trust/chain and URI verification, CRL revocation, signer-outage closure, cleanup, and no-Kubernetes-Secret evidence.
    - [ ] Mount node-generated identities into real controller, collector, and broker Pods; synchronize exact application enrollment; and retain automatic renewal, revocation consumption, signer recovery, cross-role and failure evidence.
      - [x] Add the broker's independent non-root image, ServiceAccount, immutable-digest Helm workload, mTLS Service, default-deny network boundary, split client/server SPIFFE request policies, and render/adversarial contracts.
      - [ ] Run all three long-lived applications with synchronized enrollment and lifecycle evidence.
        - [x] Split client and broker-server issuer authority, require distinct issuer names, add non-overlapping Vault roles/paths, qualify exact broker server issuance, and align example paths with CSI mounts.
        - [x] Qualify all three real binaries against four live CSI mounts, exact role/EKU and broker DNS identity, contained atomic rotation links, read-only fsGroup handoff, and controller-to-collector role-confusion denial without Kubernetes Secrets.
        - [x] Add and locally qualify a long-running evaluation enrollment projector that binds operator-governed exact SPIFFE identities to one bounded public-certificate overlap and atomically publishes the existing API registry without reading private keys.
        - [x] Add a disposable normal-service gate for the real API, controller, collector, and broker with repeated exact-mTLS no-work cycles, collector-versus-controller broker role denial, PostgreSQL readiness, secret-safe output, and bounded shutdown.
        - [x] Join the real controller and collector to live CSI mounts; observe fresh-key renewal, bounded public enrollment overlap/removal, and fresh mTLS continuity without workload restart or Kubernetes Secrets.
        - [x] Extend live rotation to the broker's independent client/server identities and prove both TLS directions retain exact closed authority after old enrollment removal without issuing a provider credential.
        - [x] Retain signer recovery, API/database/broker loss, rolling restart, and multi-replica process evidence under the local evaluation profile.
          - [x] Qualify application-visible client-certificate revocation at both API and broker ingress using a bounded provider-neutral public-CRL lifecycle, exact in-memory collector serial denial, unrevoked-controller continuity, and no Kubernetes Secret.
          - [x] Locally qualify PostgreSQL stop/start under the running normal-service topology with API live/unready separation, controller/collector closed readiness, bounded backoff, process continuity, and authenticated recovery.
          - [x] Qualify collector-broker process loss/recovery without provider issuance and with no collateral controller/collector restarts.
          - [x] Locally qualify the authorized signer-loss, restoration, and rotation path through exact PostgreSQL and mTLS authority, with no GitHub access, provider credential, or broker restart.
          - [x] Locally qualify controlled two-replica rolling restart and enrollment drift while preserving exact mTLS identity, closed stale-replica readiness, one surviving replica, server-selected collector authority, and duplicate-work closure.
  - [x] Publish, independently verify, and locally admit the broker with the controller and collector under exact non-overlapping digest policies.
  - [ ] Connect the approved issuer/CSI path, then retain live local Kubernetes cross-role, renewal, revocation, multi-replica rollout, node/pod/database/broker failure and recovery evidence.
- [x] **P1: Governed scan-intent dispatch.** Resolve each immutable `PENDING` intent against the current governed asset/owner snapshot, exact repository mapping, active policy/ruleset, evidence mode, and execution mode. Create exactly one immutable idempotent `ScanJob` or a closed governed rejection; suppress duplicate jobs for the same tenant/asset state/policy/ruleset/execution target; add forced-RLS, concurrency, replay, audit, and Docker-local tests. Provider observations cannot choose authority.
- [x] **P1: Authenticated discovery ingress and dispatch recovery.** Provider authentication/mapping, strict HTTP intake, bounded backpressure, authenticated-only quotas, fixed telemetry, migration 017, automatic capped retry, immutable dead letter, adversarial tests, and Docker-local PostgreSQL lifecycle are complete.
- [x] **P1: Distributed webhook admission and bounded secret-rotation contract.** PostgreSQL migration 022 coordinates tenant/integration quotas across API replicas under forced RLS; versioned opaque secret references permit one maximum-24-hour previous-version overlap; inline secrets, expired versions, custody/rate failure, and clock rollback fail closed. The concrete `development_file` resolver is evaluation-only.
- [ ] **P0: Production webhook secret custody and rotation operations.** Complete approved live custody and retained GitHub/Vault qualification without development fallback.
  - [x] Add the concrete certificate-authenticated Vault KV v2 exact-version resolver with no token in configuration and no development fallback.
  - [x] Add authenticated append-only activation/emergency revocation, expected-version concurrency closure, historical rollback denial, forced-RLS migration 023, immutable secret-free audit/status, schema-3.0.0 route separation, and cross-replica Docker-PostgreSQL HMAC qualification.
  - [ ] Retain approved live Vault policy/certificate/token/secret rotation and revocation, external audit correlation, HA/outage/backup/upgrade evidence, plus live GitHub webhook rotation and denial evidence.
  - [x] Add a concrete Vault KV v2 resolver using certificate authentication, memory-only short-lived tokens, exact operator mappings and versions, strict one-field secret responses, TLS lifecycle integration, no fallback, cloud-free conformance, and secret-free deployment documentation.
  - [ ] Add authenticated append-only active/previous version administration, emergency revocation, forced-RLS persistence, immutable audit, identifier-free telemetry, and multi-replica concurrency/replay tests.
  - [ ] Retain live approved Vault policy-denial, certificate/token rotation and revocation, audit correlation, HA/outage, throttling, backup/restore, upgrade, and incident evidence.
- [x] **P1: Deployable scheduled-discovery controller.** A separate one-organization `discovery-controller` workload identity, workload-only reconciliation route, strict HTTP client, single-cycle supervised executable, bounded backoff/shutdown, mTLS lifecycle integration, secret-safe probes, examples, and adversarial tests are built. HA safely reuses the serializable append-only transaction rather than adding a redundant long-lived lease. Production issuer/enrollment, signed packaging, authenticated telemetry, and live multi-replica upgrade/recovery qualification remain under P0 operations work.
- [ ] **P1: Approved discovery collectors.** Add organization-approved collectors for deployments, certificates, KMS/HSM metadata, containers, Kubernetes, CI/CD, CMDB, and signed external observations. Preserve explicit scopes, SSRF/egress controls, incomplete-visibility GRAY outcomes, source provenance, and the prohibition on unrestricted network discovery or private-key collection.
  - [x] First bounded GitHub repository/ref collector core with expiring exact authority, distinct provenance, closed coverage, fixed mappings, redirect/duplicate-JSON/substitution rejection, and migration 019.
  - [x] Authenticated collector workload, durable server-selected administrator scope/run authority, brokered short-lived exact-scope GitHub credential contract, authenticated observation upload, and immutable forced-RLS coverage/audit, with cloud-free and Docker-local qualification.
  - [x] Authenticated identifier-free aggregate collector telemetry, exact-run fixed-code operator inspection, and append-only governed failed-run recovery with unchanged-governance/retirement/overlap checks and migration 021.
  - [ ] Approved imported App-key custody, live workload issuance, authenticated telemetry transport, live HA, and live GitHub denial/credential-and-webhook-rotation/egress qualification. The executable broker mTLS peer boundary, render-qualified workload/identity contract, and AWS KMS imported-RSA runtime adapter are complete.
- [ ] **P1: Governed remediation planning and impact simulation.** Model keys and certificates as metadata/public-material-only governed assets with owners, cryptoperiods, immutable provider references, lifecycle state, consumers, trust paths, protected datasets, and rotation lineage. Add a strict versioned remediation-plan schema and deterministic read-only simulation of compatibility, blast radius, dual-trust/signing overlap, historical decrypt/verification retention, performance/quota/cost effects, rollout order, rollback feasibility, and irreversible steps. Unknown or stale dependencies must block execution; this phase holds no production write credentials and performs no mutation.
- [ ] **P2: Controlled remediation execution.** After the simulator, provider qualifications, authorization, audit, and relationship coverage are mature, add a separate remediation service with reviewed provider-specific rotation/migration connectors and GitOps pull-request flows. Require short-lived exact-resource authority, separation of duties and dual approval, signed plans, maintenance windows, idempotent locking, canary rollout, post-change verification, stop conditions, rollback where cryptographically possible, retained public verification authority, governed private-key destruction, and immutable tenant audit. The scanner remains read-only and private key material remains generated and held inside approved KMS/HSM/certificate providers.
- [ ] **P1: Signed CryptoDB and policy bundles.** Use the approved hybrid/PQC signature strategy, content digests, rollback protection, staged activation, and offline verification.
- [ ] **P1: Bounded operation dataflow extensions.** Add reviewed language-specific propagation for KDF salt/PRF/work factors, MAC truncation, AEAD nonce flow, certificate extended-key usage, and wrapper APIs without executing target code or converting uncertainty to GREEN.
- [ ] **P1: Production external evidence lifecycle.** Add importer workload identity/signatures, asynchronous quarantine and DLP, rate/retention limits, reviewed vendor adapters, comparable-coverage certification, portfolio query projections, and source badges without weakening native signed results.
- [ ] **P1: Enterprise policy-management lifecycle (`PQC-026`–`PQC-031`).** Build deterministic composition/precedence, authenticated lifecycle APIs, assignments, expiring approved exceptions, signed/offline distribution, impact preview, and reviewed policy packs. The immutable registration-only profile remains the current foundation.
- [ ] **P1: Cryptographic TrustStore/KeyStore inventory (`PQC-032`–`PQC-036`).** Build provider-neutral safe observations, public TrustStore collectors, opaque/in-place KeyStore adapters, native Windows certificate/CNG/CSP inventory, governed relationships, and continuous change detection without ingesting private-key bodies or credentials.
- [ ] **P1: Standards-based exports (`PQC-037`–`PQC-040`).** Add CycloneDX 1.6 CBOM and SARIF 2.1.0 export first, then governed signed envelopes and demand-driven projections. Existing PQCScan/SARIF/CycloneDX support is import-only except native PQCScan JSON/HTML output.
- [ ] **P1: Windows local credential-broker transport.** The full project cross-compiles for Windows and the provider-neutral verifier/listener seams are reserved. Implement an explicit named-pipe adapter with service-SID mutual authentication, restrictive SDDL, first-instance and remote-client protections, generic errors, no Unix fallback, and real Windows adversarial CI before claiming runtime support. See `docs/WINDOWS_SUPPORT.md`.

## Architecture guardrail — completed foundation only

- [x] **P0: Preserve the original product order.** Q-Discover and deterministic Q-Policy remain authoritative; AI, graph infrastructure, and dashboard work cannot bypass evidence and coverage gates.
- [x] **P0: Portable deployment decision.** One codebase supports future SaaS, dedicated, BYOC, on-premises, air-gapped, hybrid connector, and CI profiles with separate control and scan planes.
- [x] **P0: Versioned execution boundary.** Strict `ScanJob` and `ScanResultEnvelope` 1.0.0 schemas bind organization, immutable target, runner, policy/rules, and evidence mode while forbidding clone URLs, credentials, and local paths.
- [x] **P1: Reusable engine extraction.** Repository/TLS collection, suppression, policy, summaries, conclusions, and normalized report construction now run through `internal/engine`; CLI output and SQLite remain adapters.
- [x] **P1: Result authentication and replay design.** Signed submissions bind the envelope to the current lease attempt and runner key; acceptance checks compatibility, server time, revocation, deadlines, and exact idempotent retries, while PostgreSQL now persists acceptance atomically.

## Next — trustworthy semantic inventory

- [x] **P0: Evidence safety hardening.** Added persistent CI fuzz budgets, allocation instrumentation, and marker-only PKCS#12/JKS container canaries.
- [x] **P1: Java, JavaScript, and TypeScript Tree-sitter adapters.** Native grammar adapters resolve crypto-relevant calls, typed/import aliases, multiline arguments, comments, descriptive strings, JSX/TSX, and bounded redacted facts; cgo-disabled and invalid-source builds retain lexical fallback.
- [x] **P1: C/C++ and C# adapters.** Native grammars cover reviewed OpenSSL EVP/SSL/TLS and .NET RSA/ECDSA/ECDH/AES-GCM calls, with validated C cipher/group constant propagation, C# alias/type normalization, redaction, budgets, and non-cgo fallback.
- [x] **P1: Finding deduplication.** Collapse repeated line-level signals into distinct cryptographic uses without losing locations.
- [x] **P1: Suppressions.** Versioned suppression file with owner, justification, expiry, unused tracking, and non-suppressible key markers.

## Then — certificates and network inventory

- [x] **P0: Public certificate scanner.** Parse bounded public PEM certificates only; inventory public-key type/size, signature algorithm, validity, and issuer/subject. Ambiguous DER fails closed, and chain position remains a TLS concern.
- [x] **P0: Certificate safety suite.** Encrypted/unencrypted private-key blocks are never passed to the X.509 parser; repository findings remain marker-only.
- [x] **P1: Opt-in TLS endpoint scanner.** Explicit `host:port`, SNI, bounded timeout, chain/negotiation inventory, and no implicit probing.
- [x] **P1: TLS network controls.** Exact allowlist, pinned resolution, IP classification, redirect-free raw TLS, SSRF tests, and egress documentation.
- [x] **P1: TLS posture detail.** Negotiated group classification, ML-KEM hybrid transition logic, certificate chain roles, and plain-language assessment.
- [x] **P1: Asset governance metadata.** Person owner/email, platform, and system-generated last-scanned timestamp for TLS assets.
- [x] **P1: SQLite scan history.** Opt-in persistence, versioned migrations, immutable report/asset snapshots, list/show commands, and explicit age/count retention.
- [x] **P1: Deterministic scan comparison.** Compare two immutable scans for the same asset, including readiness, metadata, added/resolved/changed findings, and unchanged counts.
- [x] **P1: Dependency/manifest crypto-library inventory.** Inventory recognized direct declarations across Go, Node, Python, Maven/Gradle, NuGet, and Cargo without treating declarations as active crypto use.
- [x] **P0: Decision-trust hardening.** Streaming public-certificate ingestion, private atomic reports, read-time limits, collector-specific coverage, safe history reads, governed persistence, and strict comparison identity.

## Later MVP capabilities

- [x] Hybrid result-submission contract foundation: strict schema 1.1.0, real ML-DSA-65 plus Ed25519 all-of signing/verification, domain separation, tamper tests, and pinned provider
- [x] Migrate runner-key registration and PostgreSQL constraints to algorithm-bound Ed25519/ML-DSA-65 public keys with rotation and audited idempotent revocation
- [x] Migrate leasing eligibility, API result upload, receipts, and atomic acceptance to require the `ML-DSA-65+Ed25519-v1` profile, with lease-bound ordered key pairs and legacy downgrade rejection
- [ ] SARIF output and configurable CI exit policy
- [ ] Container image and CI/CD scanners
- [ ] Signed CryptoDB bundles and policy profiles (profile contract and classical evaluator foundation are now separate prerequisites)
- [x] Authenticated organization-scoped control-plane API foundation with separated admin/runner principals, server-authored tenant/actor fields, strict HTTP limits, and live PostgreSQL lifecycle coverage
- [ ] Production OIDC, approved workload-certificate issuer/enrollment adapter, rate limiting, and API observability (portable runner/broker TLS 1.3 mTLS plus hot-reload lifecycle foundation complete)
- [ ] Organization dashboard UI over the authenticated API (never direct PostgreSQL access)
- [x] Customer-attested external PQCScan/SARIF/CycloneDX evidence registration with explicit acquisition/source/trust/visibility provenance and no external GREEN
- [ ] Signed importer identities, quarantine/DLP, reviewed vendor mappings, comparable coverage, and native-versus-import dashboard filtering
- [ ] Managed worker, outbound customer connector, and CI result upload using the execution contracts
  - [x] Shared repository-job orchestration, acquisition, HTTP, signing, cleanup, and durable retry contracts
  - [x] Deployable evaluation worker and supervised single-concurrency lease/poll lifecycle
  - [x] Governed GitHub API resolver and private-broker contract for short-lived, least-privileged repository credentials
  - [x] Isolated GitHub App installation-token broker evaluation service with exact repository/read scope, memory cache, bounded Unix API, and token-free audit
  - [ ] Production broker custody and identity integration: provider-neutral verified App/result/TLS custody contracts are complete; select and integrate approved KMS/HSM/Vault/platform adapters plus issuer/enrollment, immutable audit, attestation policy, and revocation telemetry
    - [x] First managed worker-result custody adapter: AWS KMS ML-DSA-65 plus Ed25519 with immutable ARN/metadata/SPKI pinning, FIPS 204 external-mu context preservation, local verification, cloud-free conformance tests, and explicit no-fallback configuration
    - [x] Opt-in live AWS integration harness plus retained, alias-free, exact-role CloudFormation qualification template and cloud-free deployment guardrail test
    - [ ] Execute the authorized live AWS gate and retain CloudTrail correlation, denial/throttling/disabled-key/wrong-region evidence, rotation/revocation telemetry, and region/quota/latency review
    - [x] Google Cloud KMS ML-DSA-65 external-mu plus Ed25519 adapter with exact CryptoKeyVersion/metadata/protection/public-format pinning, CRC32C request and response integrity, local verification, shared FIPS 204 transformation, cloud-free conformance tests, strict no-fallback worker configuration, and SDK lifecycle cleanup
    - [x] Opt-in Google Cloud integration harness plus destruction-protected, signing-only Terraform qualification module with a four-permission exact-key custom role and cloud-free deployment guardrail test
    - [ ] Execute the authorized live Google Cloud gate and retain Cloud Audit Logs correlation, denial/throttling/disabled-key/wrong-version evidence, workload-identity proof, rotation/revocation telemetry, and location/quota/latency/cost review
    - [ ] Portable on-premises result-signing adapter after ML-DSA context/external-mu conformance is proven
  - [ ] Additional governed provider adapters (GitLab, Bitbucket, Azure DevOps) as demand requires
  - [x] Portable TLS 1.3 mTLS runner/broker identity with exact SPIFFE/fingerprint enrollment and no bearer fallback
  - [x] Provider-neutral atomic certificate/trust/enrollment refresh, rotation overlap, request-time registry revocation, bounded last-known-good failure handling, and local short-lived-CA tests
  - [ ] Production certificate issuer/enrollment integration plus approved concrete non-exportable TLS and portable on-premises result signer adapters; AWS and Google Cloud KMS result signing are implemented but still need authorized live qualification gates
  - [x] Heartbeat, cancellation, classified failed-job reporting, and dead-letter handling
  - [x] Operator quotas, generic workspace inspection, minimal metrics/readiness, and hardened evaluation container profile
  - [x] Fail-closed Kubernetes sandbox/default-deny egress baseline with immutable-digest and encrypted-storage requirements plus contract/CI gate
  - [x] Tag-only multi-architecture GHCR worker build with SPDX SBOM, maximum BuildKit provenance, keyless Cosign signing, exact identity verification, and local contract gate
  - [ ] Production qualification of the selected RuntimeClass and exact control-plane/provider/DNS/KMS egress overlays
  - [x] First authorized signed development release (`v0.25.0`) with independent digest, identity, transparency-log, SBOM, and provenance verification
  - [ ] Kubernetes signature admission and Helm/OpenShift qualification (fail-closed Cosign v3 bundle policy, exact release identity, controller values, secret-safe positive private-GHCR admission, unrelated-repository denial, missing-digest denial, and split strict-schema worker/admission Helm packaging complete locally; production controller distribution/HA/upgrade/recovery, air-gap trust, and live Kubernetes/OpenShift runtime/SCC/storage/egress qualification remain)
  - [ ] Authenticated observability
- [x] Docker Compose evaluation topology and split strict-schema Helm packaging with standard Kubernetes and OpenShift-compatible profiles; live platform qualification remains under production worker hardening
- [ ] Air-gap installation/update design with signed offline rules and image mirroring
- [ ] Owner directory integration with verified identities and delegated ownership
- [ ] Authorized notification service with templates, opt-in policy, rate limits, delivery status, and immutable audit events
