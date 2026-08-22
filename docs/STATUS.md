# Current project status

**As of:** 2026-08-22
**Source version:** `0.38.0`
**Implementation baseline:** deterministic scanning/policy, enforced cryptographic-use inventory and source gate, authenticated discovery lifecycle, signed image admission, exact enrollment projection, normal mTLS traffic, live CSI renewal, locally qualified API/broker client-certificate revocation, API/PostgreSQL outage recovery, collector-broker process recovery, two-replica rolling identity replacement, and authorized evaluation signer recovery
**Current development edge:** add concrete provider-neutral production secret custody plus authenticated webhook-secret rotation and revocation operations without development-file fallback
**Immediate next slice:** define and implement one approved managed or on-premises secret resolver adapter behind the existing opaque-reference contract, with authenticated version activation/revocation, overlap bounds, audit correlation, denial telemetry, and cloud-free qualification

This file is the canonical plain-language status summary. See [Project charter](PROJECT_CHARTER.md) for status vocabulary, [Current Architecture V37](CURRENT_ARCHITECTURE_V37.html) for the compact synchronized data flow and color legend, [Cryptographic agility](CRYPTO_AGILITY.md) for the algorithm replacement contract, and [Tabbed Production Architecture](PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) for the four-view system, native scan, imported evidence, and current-status companion. V3 through V36 remain historical snapshots.

## Built and tested

- Versioned project charter, canonical status and traceability, mandatory repository guidance, two repository-local workflow skills, synchronized versioned current-architecture diagrams with legends, decomposed qualification TODOs, and an automated CI/Make drift gate.
- Versioned product crypto-agility catalog with eleven current use cases, closed authority/selection/algorithm states, replacement and migration requirements, defensive-copy validation, and a production-source import gate. New Go cryptographic dependencies fail governance until registered. Fixed workload-fingerprint and provider-protocol algorithms remain explicit `PQC-041` migration debt.
- Go CLI, reusable repository/TLS engine, normalized findings, CBOM, JSON/HTML reports, and optional SQLite history/comparison.
- Bounded semantic repository detection for Python, Go, Java, JavaScript/TypeScript, C/C++, and C#/.NET with safe fallbacks.
- Public-certificate and explicit TLS inventory with private-key exclusion, SSRF controls, and coverage-aware failure reporting.
- Independent deterministic PQC readiness, operation-aware classical security, named standards posture, and coverage decisions.
- Organization-scoped PostgreSQL control-plane foundation with forced RLS, migrations, assets, policy-profile registration, asset relationships, jobs, leases, audit, imported evidence, and signed-result acceptance.
- Hybrid `ML-DSA-65+Ed25519-v1` lease-bound result signatures with replay, downgrade, compatibility, revocation, and atomic acceptance checks.
- Supervised single-job worker, bounded resource policy, cancellation/renewal/failure lifecycle, durable outbox, allowlisted local Git and governed GitHub API acquisition, and isolated GitHub App credential-broker contracts.
- Provider-neutral workload-certificate and signing-custody contracts plus AWS and Google Cloud KMS worker-result adapters with cloud-free conformance tests.
- Keyless signed multi-architecture worker release, SPDX SBOM/provenance, local Cosign v3 admission qualification, fail-closed Kubernetes sandbox/egress baseline, and split Kubernetes/OpenShift-compatible Helm packaging.
- Native-versus-imported evidence provenance with reviewed PQCScan, SARIF, and CycloneDX normalized import adapters.
- Continuous-discovery authentication/normalization contracts, deterministic `NEW`/`CHANGED`/`UNCHANGED` reconciliation, immutable forced-RLS observations, and atomic immutable `PENDING` intents for `NEW`/`CHANGED`.
- Append-only governed dispatch configuration, exact repository mapping, current asset/owner and active compatible policy resolution, immutable job/outcome transactions, SHA3-384 duplicate identity, fixed closed rejection, forced RLS, and cloud-free plus Docker-local test coverage.
- Provider-neutral HTTP ingress with strict GitHub HMAC-SHA-256 authentication, installation/repository mapping, bounded bodies/concurrency, authenticated-only rate quotas, fixed responses, secret-safe counters, and adversarial tests.
- Deterministic capped dispatch recovery with append-only fixed-code attempts, scheduled eligibility, and an immutable final `DEAD_LETTERED` outcome. Migration 017, RLS, automatic recovery, scheduling, and authenticated lifecycle passed against disposable PostgreSQL 17.
- Administrator-governed append-only discovery schedules with exact integration/scope authority, deterministic `AWAITING`/`CURRENT`/`STALE`/`MISSING` visibility, explicit terminal `RETIRED`, retirement-safe observation/dispatch handling, forced-RLS migration 018, and cloud-free adversarial/race coverage. Migration 018, transition/recovery/retirement behavior, pending-intent rejection, RLS, immutability, governed dispatch, and authenticated API lifecycles passed against disposable PostgreSQL 17.
- Separate `pqcscan-controller` process with one-organization `discovery-controller` authority, static evaluation or exact mTLS SPIFFE authentication, workload-only one-transition API, strict tenant/digest response verification, single-cycle polling, capped backoff/jitter, bounded shutdown, and secret-safe probes/events. Cloud-free command, authority, role-confusion, response-substitution, concurrency, and shutdown tests pass; production packaging and live HA qualification remain open.
- GitHub App broker signer recovery is locally qualified for evaluation custody through the real authorized path: altered run authority is denied before signer access, valid exact authority reaches a strict no-token loopback denial server, missing key material fails before provider access, and restoration or rotation recovers through the next request without broker restart. Production non-exportable custody and real GitHub qualification remain open.
- Provider-neutral approved repository-collector authority, closed COMPLETE/FAILED coverage, distinct `repository-collector` provenance, exact target/ref substitution rejection, and a bounded GitHub ref adapter with fixed governed mappings, HTTPS/explicit-loopback transport, redirect refusal, short-lived credential seam, unique-JSON checks, and secret-safe errors. Migration 019 preserves source provenance in immutable observations and lifecycle configuration.
- Separate `pqcscan-collector` workload with exact static/mTLS identity, server-selected five-minute run authority, supervised one-run execution, authenticated normalized observation upload, independent exact-run broker authorization, bounded GitHub App issuer adapter, immutable forced-RLS authority/coverage/audit records, and Docker-local replay/RLS/expiry/completion tests. A separate `pqcscan-collector-broker` executable now requires an exact enrolled repository-collector mTLS peer, binds certificate-derived tenant/collector to immutable run authority before redemption, and authenticates independently to the control plane without bearer fallback. Broker packaging, approved workload issuance, non-exportable App custody, authenticated telemetry transport, live GitHub qualification, and HA remain open.
- Administrator-only collector operations with identifier-free fixed-window aggregate telemetry, exact-run closed-code inspection, and append-only idempotent failed-run recovery. Migration 021 uses forced RLS and INSERT/SELECT-only grants; recovery revalidates unchanged current scope and retirement, refuses overlap, preserves the failed run, and creates a fresh five-minute replacement authority for the same collector.
- Tenant/integration-scoped distributed webhook admission through PostgreSQL migration 022, coordinating API replicas under forced RLS with one bounded mutable counter row and no provider or secret material. Provider-neutral webhook secret resolution now uses versioned opaque references with one bounded previous-version overlap; expired, missing, malformed, or unavailable custody fails closed. The concrete `development_file` resolver is evaluation-only.
- Separate minimal non-root controller, collector, and collector-broker images and strict workload packaging with independent service accounts, ConfigMaps, CSI enrollment references, at least two replicas, disruption budgets, topology spread, immutable-digest and role-swap closure, restricted pod security, and default-deny networking. The broker alone has an internal collector-only mTLS Service plus separate client-only and server-only credential-broker identities. The chart now requires distinct client and broker-server Issuer names, and the local Vault profile qualifies non-overlapping client/server roles and paths including exact broker server issuance. Provider egress remains closed. No key bodies or Kubernetes service-account authority enter the workloads.
- Secret-safe `identity-check` commands in all three real binaries plus contained Kubernetes atomic-mount loading, read-only `fsGroup` handoff, exact client/server SPIFFE and EKU validation, and exact internal broker DNS identity. Docker Desktop locally qualified four live CSI mounts and controller-to-collector role-confusion denial using memory-backed executable staging. This is real-binary mount qualification, not long-running application or released-image execution.
- A separate long-running `pqcscan-enrollment-projector` consumes an operator-governed strict plan plus public client certificates only, verifies exact SPIFFE/client purpose and a maximum two-certificate overlap, rejects certificate-controlled tenant/role substitution, and atomically publishes the existing control-plane fingerprint registry. The file-plan adapter is evaluation only; authenticated production enrollment administration and immutable audit remain open.
- A disposable normal-service harness runs the real API plus two controller, collector, and broker replicas. Independent same-role ECDSA P-384 certificates remain bounded to two fingerprints. Atomic enrollment replacement makes one stale controller/collector unready and its broker client unauthorized while the current replica remains available; each stale side is then replaced with a pre-enrolled identity and recovers exact closed mTLS behavior. The final pair survives PostgreSQL stop/start, a simultaneous PostgreSQL collector race issues exactly one authority, and an exact governed fixture qualifies evaluation signer loss/restoration/rotation without GitHub access or token issuance. The separate external-Vault CSI drill retains live renewal, broker process recovery, overlap/removal, and scoped client revocation.
- The same disposable normal-service topology now survives a PostgreSQL stop/start without restarting the API, controller, collector, or broker. API liveness remains available while database-backed readiness fails; controller and collector readiness close on fixed dependency-cycle failures, bounded retries keep the processes supervised, and authenticated no-work cycles restore readiness after PostgreSQL returns. This is local single-node recovery evidence, not PostgreSQL failover or production qualification.
- Tag-only controller/collector/broker OCI release contracts with fixed role repositories and Dockerfiles, Linux AMD64/ARM64 builds, SPDX SBOM and maximum provenance, GitHub OIDC keyless Cosign v3 signing, source/commit/ref/role claims, independent verification, and separate exact-digest enforce-mode admission policies. Release `v0.38.0` published all three digests from commit `854ba73c9f34284652b22a64f8f19262486ffed4`; CI and a separate local Cosign v3.1.3 run verified every role, and Docker Desktop admitted all three while denying unavailable digests and an unrelated repository.

## Locally qualified or evaluation only

- Static bearer administrator authentication and local PostgreSQL Compose topology.
- Evaluation worker container and development file-based identity/custody adapters.
- GitHub App broker evaluation signing key lifecycle recovery passes focused tests and the authorized normal-topology no-token denial path. Non-exportable production custody and real GitHub qualification remain unqualified.
- GitHub App broker evaluation signer and locally governed acquisition paths.
- Generated-CA TLS 1.3 mTLS, renewal, trust rotation, and revocation lifecycle.
- Kubernetes sandbox, Cosign admission, private-registry path, and Helm rendering in local/disposable environments.
- Pinned Secrets Store CSI Driver 1.6.0 core on Docker Desktop with all three node instances healthy, mounted-file rotation enabled, Kubernetes Secret synchronization and provider token requests disabled, and no provider or provider class installed.
- Pinned cert-manager v1.20.3 plus cert-manager CSI v0.16.0 provider foundation on Docker Desktop, registered on all three nodes with automatic request approval disabled and no issuer, certificate request, certificate, or private-key material created.
- Closed cert-manager CSI Helm mode with mounting-ServiceAccount token requests, separate controller/collector/broker create and policy-use RBAC, exact issuer/namespace/SPIFFE-role policies, ECDSA P-384 one-hour requests, fresh renewal keys, and no Kubernetes Secret. Controller and collector are client-only; the broker has separate client-only and server-only leaves. The chart path is render-qualified; it creates no approver, issuer, certificate, or key.
- Pinned approver-policy v0.27.0 on Docker Desktop with exact cert-manager signer authority, two replicas, and a disposable live drill that approved the exact controller role, denied controller-to-collector role confusion, issued no certificate without the external signer, and persisted no private key. This qualifies approval behavior locally, not external PKI or workload identity.
- Digest-pinned Vault 1.21.4 external local PKI on Docker Desktop with split client/server signing paths, ECDSA P-384 identities, public CRL publication, signer-outage closure, and no Kubernetes Secret. Controller, collector, and the broker's independent client/server identities remain running across CSI fresh-key renewal, public enrollment overlap/removal, and forced fresh connections. API and broker CRL consumption rejects the exact revoked collector serial locally. Vault dev mode, file distribution, and provider custody remain evaluation-only.
- The evaluation enrollment projector consumed live CSI-issued public certificates, produced deterministic SHA-384 fingerprints, published explicit six-entry client overlap, removed old controller/collector/broker fingerprints, and denied role substitution without reading workload keys. This qualifies local workload renewal consumption, not authenticated production enrollment governance, revocation enforcement, or telemetry.
- AWS and Google Cloud KMS adapter contracts and opt-in live harnesses; authorized live provider qualification is not yet retained.
- Customer-attested external imports remain partial and cannot produce aggregate GREEN.
- Organization policy profiles remain immutable registration records; asset-specific dispatch configuration now activates one exact profile for automatic repository jobs. General multi-profile composition and signed distribution are not yet implemented.

## Production qualification still required

- Production OIDC/SAML user identity, approved workload issuer/enrollment, non-exportable App/TLS/on-premises result custody, and identity/key revocation telemetry.
- Completion of `PQC-041` algorithm-labelled enrollment migration, successor transport/certificate profiles, and operational cryptographic activation/deprecation qualification.
- Live AWS and Google Cloud KMS denial, throttling, wrong-region/version, rotation, audit-correlation, latency, quota, and cost evidence.
- Kubernetes and OpenShift RuntimeClass/SCC/storage/CNI/egress, controller HA, upgrade, recovery, and air-gap trust qualification.
- Authenticated observability, immutable operational audit correlation, production controller distribution, and independent release approval.
- Importer workload identity, quarantine/DLP, rate/retention controls, vendor mappings, and comparable-coverage certification.

## Active architecture gap

Continuous discovery now has a built provider-authenticated intake, distributed tenant/integration admission, bounded secret-rotation contract, bounded dispatch recovery, scheduled visibility lifecycle, separately authenticated controller, authenticated repository collector runner, an executable exact-mTLS collector broker boundary, governed operator telemetry/recovery, and locally render-qualified controller/collector/broker packaging. The next discovery slices must:

1. Integrate an approved managed or on-premises webhook-secret resolver with authenticated rotation administration, revocation telemetry, and audit correlation; the development file resolver is not production custody.
2. Retain live GitHub denial, credential and webhook-secret rotation, restricted-egress, audit-correlation, and failure-drill evidence.
3. Retain released-image Kubernetes Deployment/PDB/node recovery and authenticated telemetry with no collector/provider authority broadening. Process-level two-replica rolling identity replacement, authorized evaluation signer recovery, application-visible client-certificate revocation, and API/PostgreSQL stop/start recovery are locally qualified.

## Next three development slices

1. Concrete production secret custody plus authenticated rotation/revocation operations.
2. Live GitHub denial, rotation, egress, audit-correlation, and recovery qualification.
3. Released-image Kubernetes/OpenShift HA, upgrade, node, CNI, and database-failover qualification.

Production-worker qualification continues as a separate evidence track and does not block cloud-free dispatcher development.

## Explicitly deferred

- Dashboard, owner notification delivery, and directory integration.
- Container image, CI/CD, cloud, Kubernetes, CMDB, KMS/HSM, and broader runtime collectors.
- Signed CryptoDB/policy activation and offline distribution.
- Enterprise policy lifecycle, deterministic composition/precedence, assignments, expiring exceptions, impact preview, and curated regional/industry packs (`PQC-026`–`PQC-031`).
- TrustStore, opaque KeyStore, native Windows certificate/CNG/CSP, store-relationship, and continuous-change collectors (`PQC-032`–`PQC-036`).
- CycloneDX CBOM and SARIF exports, governed export envelopes, and individually reviewed additional format projections (`PQC-037`–`PQC-040`). Existing SARIF and CycloneDX support is bounded partial import, not export.
- Complete runtime crypto-agility migrations and deprecation operations beyond the built catalog/source gate (`PQC-041`).
- Deterministic remediation planning and impact simulation.
- Controlled remediation execution with production write authority.
- Windows named-pipe credential-broker transport and real Windows adversarial CI.
