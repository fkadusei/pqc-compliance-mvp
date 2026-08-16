# Current project status

**As of:** 2026-08-15  
**Source version:** `0.25.0`  
**Implementation baseline:** governed continuous-discovery dispatch plus versioned drift control
**Current development edge:** immutable intent-to-job dispatch outcomes
**Immediate next slice:** authenticated discovery ingress and dispatch recovery

This file is the canonical plain-language status summary. See [Project charter](PROJECT_CHARTER.md) for status vocabulary, [Current Architecture V4](CURRENT_ARCHITECTURE_V4.html) for the compact synchronized data flow, and [Tabbed Production Architecture](PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) for the four-view system, native scan, imported evidence, and current-status companion. V3 remains a historical snapshot.

## Built and tested

- Versioned project charter, canonical status and traceability, mandatory repository guidance, two repository-local workflow skills, synchronized versioned current-architecture diagrams, decomposed qualification TODOs, and an automated CI/Make drift gate.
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

## Locally qualified or evaluation only

- Static bearer administrator authentication and local PostgreSQL Compose topology.
- Evaluation worker container and development file-based identity/custody adapters.
- GitHub App broker evaluation signer and locally governed acquisition paths.
- Generated-CA TLS 1.3 mTLS, renewal, trust rotation, and revocation lifecycle.
- Kubernetes sandbox, Cosign admission, private-registry path, and Helm rendering in local/disposable environments.
- AWS and Google Cloud KMS adapter contracts and opt-in live harnesses; authorized live provider qualification is not yet retained.
- Customer-attested external imports remain partial and cannot produce aggregate GREEN.
- Organization policy profiles remain immutable registration records; asset-specific dispatch configuration now activates one exact profile for automatic repository jobs. General multi-profile composition and signed distribution are not yet implemented.

## Production qualification still required

- Production OIDC/SAML user identity, approved workload issuer/enrollment, non-exportable App/TLS/on-premises result custody, and identity/key revocation telemetry.
- Live AWS and Google Cloud KMS denial, throttling, wrong-region/version, rotation, audit-correlation, latency, quota, and cost evidence.
- Kubernetes and OpenShift RuntimeClass/SCC/storage/CNI/egress, controller HA, upgrade, recovery, and air-gap trust qualification.
- Authenticated observability, immutable operational audit correlation, production controller distribution, and independent release approval.
- Importer workload identity, quarantine/DLP, rate/retention controls, vendor mappings, and comparable-coverage certification.

## Active architecture gap

Continuous discovery now reaches a durable immutable job or closed rejection. The next ingress/recovery slice must:

1. Add provider-specific signature verification and installation/repository mapping behind the provider-neutral authenticator.
2. Expose a strict authenticated and rate-limited HTTP intake with fixed response vocabulary and bounded bodies.
3. Add bounded dispatcher retry/backoff and immutable dead-letter or operator-review outcomes without reopening completed dispositions.
4. Expose secret-safe aggregate telemetry and preserve tenant, replay, chronology, and provider-authority boundaries.
5. Keep the ordinary validation path cloud-free and retain Docker-local PostgreSQL qualification.

## Next three development slices

1. Authenticated, rate-limited discovery HTTP intake plus bounded dispatch retry/dead-letter handling.
2. Scheduled deterministic `STALE`, `MISSING`, and `RETIRED` reconciliation.
3. Approved repository-provider adapters and operator-safe discovery telemetry.

Production-worker qualification continues as a separate evidence track and does not block cloud-free dispatcher development.

## Explicitly deferred

- Dashboard, owner notification delivery, and directory integration.
- Container image, CI/CD, cloud, Kubernetes, CMDB, KMS/HSM, and broader runtime collectors.
- Signed CryptoDB/policy activation and offline distribution.
- Deterministic remediation planning and impact simulation.
- Controlled remediation execution with production write authority.
- Windows named-pipe credential-broker transport and real Windows adversarial CI.
