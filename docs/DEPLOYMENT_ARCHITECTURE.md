# Portable enterprise deployment architecture

`PQC-043C2B4D3` adds production token-custody orchestration but no approved external implementation. Each identity plane needs one scope-matched `production-session-token-custody` coordinator, one PostgreSQL ledger and one distinct production `SessionTokenMaterialCustody`. The external provider must enforce exact authority, token TTL, protected serialization, encryption/integrity, access logging, atomic storage, validation/load and idempotent deletion. Reconciliation must be supervised before login admission; READY material unbound for 30 seconds is abandoned. The BFF must Bind after exact session commit and before cookies. D4 selects concrete local/managed adapters and packages them with D1/D2; simply applying migrations 084-085 does not enable production login.

`PQC-043C2B4D2` adds the durable intent composition contract but no approved provider instance. Each deployed public or private identity plane must construct one PostgreSQL ledger fixed to its organization, plane, HTTPS origin and provider, plus one separately approved production `AuthenticationIntentMaterialCustody`. Evaluation memory custody cannot be selected. The custody system must support exact put/atomic-take/idempotent-delete, enforce the full authority, expire material within the intent TTL and exclude plaintext from logs/backups. D4 must supervise reconciliation and prove that listener, database and custody rollout/rollback stay matched. Do not enable an external login merely because migrations 082-083 are present.

`PQC-043C2B4D1` provides a direct-TLS listener library, not a released service. A future production composition must supply two distinct bind addresses, origins, production-active identity profiles, leaf certificates and handler graphs. Public-user and private-administration network reachability must also be separated outside the process. Do not place the private port behind a public ingress. Reverse proxy, load balancer and API gateway modes remain closed until D4 supplies an authenticated gateway contract; forwarded identity headers are intentionally rejected by the direct profile. D2/D3 must supply approved intent/token custody before a provider login deployment can be enabled.

Open the standalone [Production Architecture Diagram](PRODUCTION_ARCHITECTURE.html) for the full target-state control-plane, scan-plane, data, customer-boundary, and operations view.

## Objective

Use one product codebase and one set of versioned contracts across managed SaaS, dedicated managed service, customer-cloud, self-managed/on-premises, air-gapped, hybrid connector, and CI execution. Deployment boundaries may change; scanner semantics and deterministic policy behavior must not.

## Logical architecture

```mermaid
flowchart LR
  A["Organization users"] --> GW["Customer/vendor gateway or WAF"]
  GW --> WEB["pqcscan-web: static UI + Go BFF + server sessions"]
  WEB --> CP["Control plane: API, policy, scheduler, audit"]
  CP --> Q["Leased scan-job queue"]
  Q --> MW["Managed ephemeral worker"]
  Q --> CC["Customer-hosted connector"]
  CI["Customer CI runner"] --> SE["pqcscan engine"]
  MW --> SE
  CC --> SE
  SE --> RE["Authenticated result envelope"]
  RE --> CP
  CP --> PG["PostgreSQL"]
  CP --> OS["S3-compatible object storage"]
  CP --> NT["Audited notification service"]
```

ADR 0104 selects one future matched `pqcscan-web` artifact containing a static React/TypeScript/Vite UI and Go BFF. `PQC-043A` now builds the provider-neutral session/custody/identity/gateway/role contract and exact no-fallback selection, but not the BFF listener or providers. The customer/vendor gateway provides edge controls but does not become tenant/role authority. The BFF is the confidential OIDC client, keeps tokens behind server custody, creates opaque browser sessions and forwards only allowlisted API operations. SAML normally federates through an approved identity broker. The browser never receives OAuth/repository credentials, connects to PostgreSQL, clones source, probes arbitrary targets, calculates posture or executes the scanner. The API process does not scan untrusted content. Workers run the same Go engine used by the local CLI.

## Deployment profiles

| Profile | Control plane | Worker location | Source location | Result location |
|---|---|---|---|---|
| Multi-tenant SaaS | Vendor cloud, tenant isolated | Managed or connector/CI | Ephemeral managed workspace or customer environment | Selected SaaS region |
| Dedicated managed | Dedicated vendor-managed environment | Dedicated workers | Dedicated environment or connector | Dedicated storage |
| Customer cloud / BYOC | Customer AWS, Azure, or GCP account | Customer account | Customer account | Customer account |
| Self-managed / on-premises | Customer infrastructure | Customer infrastructure | Customer infrastructure | Customer infrastructure |
| Air-gapped | Disconnected customer infrastructure | Disconnected environment | Disconnected environment | Disconnected environment |
| Hybrid | Vendor SaaS | Connector or CI | Customer environment | Governed normalized results in SaaS |

The application remains logically organization-scoped in every profile. A self-managed installation begins with one organization but does not use a separate schema or product fork.

## Minimal deployable product topology

Start with the matched static-UI/Go-BFF service, modular control-plane service, a separate scanner worker, PostgreSQL, and optional S3-compatible object storage. PostgreSQL is also the first planned session-metadata adapter behind a provider-neutral interface; production identity-provider token bodies remain behind separately qualified custody and never in browser/database metadata. Use PostgreSQL job tables and session metadata before introducing Redis, Kafka, OpenSearch or a graph database. New infrastructure requires demonstrated need and an ADR.

Development and evaluation can use Docker Compose. The checked-in Kubernetes worker baseline expresses fail-closed pod, runtime, storage, immutable-image, signature-admission, and default-deny network requirements, but deliberately cannot run until site-specific dependencies are supplied and qualified. Separate Helm charts now package the namespaced worker and cluster-scoped signature policy without merging their administrative privileges. Strict values schemas retain the fixed signed-image authority and sandbox controls; a standard Kubernetes profile pins numeric non-root identity, while an OpenShift-compatible profile delegates numeric identity to the platform without requesting `anyuid` or installing a custom SCC. The release profile builds an SBOM/provenance-bearing Linux AMD64/ARM64 worker manifest list and keyless-signs its exact GHCR digest under a closed workflow/tag identity; no long-lived CI signing key exists. The first authorized development release, a controller-specific Cosign v3 bundle policy, local positive/negative private-registry admission, and Helm render/contract gates are complete. Production completion still requires policy-controller distribution and availability qualification, live Kubernetes/OpenShift runtime and egress qualification, air-gap trust qualification, upgrade/recovery testing, and independent release approval. Stateful services may be external customer-managed or cloud-managed endpoints.

The development PostgreSQL profile binds only to localhost and separates administrative migration credentials from the restricted application role. Forced row-level security and organization-bearing composite keys protect normal runtime queries from missing tenant predicates. The HTTP adapter derives tenant context from its authenticated principal and is the authorization boundary; its static tokens are local-only. Portable TLS 1.3 mTLS authenticates runners, credential brokers, and discovery controllers with exact enrolled certificate fingerprints and role-bearing SPIFFE identities. Provider-neutral lifecycle interfaces hot-reload complete renewed certificate, trust, and enrollment snapshots. Production installation establishes managed-local private administration; OIDC/SAML/LDAP/AD may be added later per access plane by current administrators. The separate `pqcscan-controller` has only one-organization authority to request one due visibility transition; it has no database, provider, scanner, policy, retirement, or remediation authority. The worker implements supervised single-concurrency lease/acquire/scan/clean/evidence/sign/outbox/upload for controlled evaluation. It supports operator-mapped local Git and governed GitHub API acquisition; the credential brokers keep App private-key custody outside workers, independently redeem exact authority, and narrow short-lived GitHub tokens to one repository and contents-read. Both brokers now have a shared AWS KMS imported-RSA runtime adapter with exact ARN/Region/fingerprint/algorithm verification and no file fallback. GitHub key import/escrow remains an external custodian boundary outside PQCScan. Core-owned signing plans, pinned public keys, verified provider responses, and opaque TLS signers form the provider-neutral custody seam. Static control-plane tokens, exportable workload TLS keys, development result seeds, the broker's evaluation RSA file, and stdout audit are not production adapters. The cloud-free and Docker-local profiles preserve the same contracts and decisions; see `LOCAL_AND_PRODUCTION_PROFILES.md`, `POSTGRES_DEVELOPMENT.md`, `CONTROL_PLANE_API.md`, `DISCOVERY_CONTROLLER_OPERATIONS.md`, `WORKER_OPERATIONS.md`, `CREDENTIAL_BROKER_OPERATIONS.md`, `SIGNING_CUSTODY.md`, `WORKLOAD_IDENTITY_OPERATIONS.md`, and ADRs 0028–0032, 0038–0062, and 0090.

ADR 0096 gives the worker credential broker a distinct immutable OCI release and admission authority. Historical v0.39.0 predates remote mTLS; protected v0.40.0 provides the matching command-capable pair. ADR 0097 supplies no-fallback Unix or mTLS commands with independent runner-client and broker-server identity. ADR 0098 chart 0.3.1 pins independently verified/pair-admitted worker digest `8eb06113…` and broker digest `3d2461f6…`; they render in separate Deployments and token-free ServiceAccounts, connect only through an internal ClusterIP Service, require three external CSI identity purposes, retain the encrypted worker outbox, and apply default-deny per-role control-plane/broker/platform-DNS policy. GitHub/KMS/metadata/public egress and cloud IAM remain absent until reviewed site overlays are qualified. Same-host profiles retain the Unix peer contract. OpenShift rendering delegates numeric identity without collapsing application mTLS or asking for `anyuid`; live SCC/CNI/CSI behavior remains unqualified.

Provider interfaces should cover:

- SQL persistence: PostgreSQL.
- Artifact storage: S3-compatible first, with Azure Blob/GCS adapters when demanded.
- Job leasing: PostgreSQL first; cloud queue or NATS adapters later.
- Secrets and encryption: cloud KMS or customer Vault/HSM integration; no scanner private keys.
- Browser identity/session: OIDC code plus PKCE through the Go BFF; SAML normally through an approved identity broker; direct SAML and SCIM remain provider-neutral separately qualified adapters.
- Browser edge: gateway/WAF/Ingress/reverse-proxy contract with trusted proxy identity/header/host/route controls; control plane remains final tenant/RBAC authority.
- Notifications: SMTP/provider adapter outside the scanner.
- Observability: OpenTelemetry with tenant-safe logs and optional export.

## Control-plane responsibilities

- Authenticate users and service identities and enforce organization-scoped RBAC.
- Synchronize authorized assets from source-control/cloud integrations.
- Resolve mutable repository refs to immutable commit SHAs before enqueueing.
- Select a signed ruleset, named policy profile, execution mode, evidence policy, deadline, and owner snapshot.
- Persist immutable job requests and legal state transitions.
- Lease jobs only to compatible registered runners and reject stale lease attempts, incompatible results, revoked keys, and altered signed content.
- Verify the signed submission and record server receipt time independently of runner timestamps.
- Atomically insert the idempotency receipt, immutable result, and terminal job transition before policy display.
- Maintain asset history, suppressions, comparisons, retention, notifications, and audit events.

The control plane must not accept an arbitrary repository clone URL, worker filesystem path, credential, or unregistered TLS destination in a scan request.

## Scan-plane responsibilities

- Authenticate as a runner and accept only authorized, leased jobs.
- Acquire short-lived, least-privileged source credentials or use connector-local credentials.
- Materialize the authorized commit into an ephemeral private workspace.
- Run with non-root identity, read-only base filesystem, resource/time limits, no container socket, and restricted egress.
- Apply the requested evidence policy before data leaves the worker.
- Delete the workspace after completion and upload only a validated result envelope inside a signed, lease-bound submission.
- Honor cancellation and deadlines; report partial collection rather than manufacturing success.

Managed repository workers may access the source provider and result endpoint only. Customer connectors initiate outbound authenticated connections; they require no inbound public listener. CI mode runs the engine in the customer's existing pipeline and uploads the same envelope.

The implemented worker boundary keeps provider acquisition, credential issuance, result private-key custody, result transport, and durable retry behind separate interfaces. Its HTTP clients reject redirects and require HTTPS except on explicitly enabled loopback development. Its file outbox privately stores the exact complete signed object before upload and retries it before leasing new work. Its supervisor runs one cycle at a time with bounded jitter, exponential backoff, failure limits, and graceful cancellation. The local-Git adapter verifies an allowlisted immutable object and exports only bounded regular files. The GitHub adapter maps governed IDs to an approved repository, obtains a memory-only short-lived contents-read token from the isolated broker, traverses exact objects under quotas, and verifies blob identities. The broker independently redeems exact authority, maps one installation/repository, narrows and verifies provider authority, caches only within complete authority, and audits delivery without credentials or capabilities. Result and App custody adapters cannot choose canonical claims; returned signatures are verified against pinned public keys. AWS and Google Cloud KMS are isolated managed result adapters; imported-key AWS KMS is a separate GitHub App adapter. Production still requires authorized live provider/custodian qualification, approved TLS and portable on-premises result custody, provider revocation telemetry, restricted egress and sandbox policy, immutable audit, and tenant-safe observability.

## Versioned execution contracts

`ScanJob` schema 1.0.0 carries organization/job IDs, authenticated actor, deadline, execution mode, governed asset/owner context, immutable target, content-addressed ruleset and policy, and evidence mode. Repository jobs identify an authorized integration/repository/ref/commit; clone URLs, credentials, and local paths are forbidden.

`ScanResultEnvelope` schema 1.0.0 binds a deterministic report to the job, organization, asset, runner, execution mode, immutable target, rule/policy digests, evidence mode, and start/completion times. Failures are job-state events and do not masquerade as report envelopes. The server supplies receipt/acceptance time.

`HybridResultSubmission` schema 1.1.0 signs identical result-envelope claims with an exact ordered `ML-DSA-65+Ed25519-v1` key pair, including lease ID/attempt, idempotency key, signer references, profile, signature time, and envelope digest. The acceptance policy independently loads the current lease, both keys, job, compatibility allowlists, state, and server time. Exact complete-object retries receive the original receipt; different content—including a newly randomized ML-DSA signature—under the same idempotency key and new submissions after a terminal transition are rejected. The tenant-scoped registry stores only size- and algorithm-bound public verification keys, supports rotation by immutable key ID, and preserves history through audited revocation. Legacy Ed25519-only submissions can finish only already-issued pre-migration leases; new leases require both algorithms.

Legal job transitions are:

```text
QUEUED -> RUNNING | CANCELLED
RUNNING -> COMPLETED | PARTIAL | FAILED | CANCELLED
```

Terminal states cannot transition. New acceptance must insert the unique tenant/job/idempotency receipt and terminal state in one PostgreSQL transaction guarded by the current lease attempt. Signature verification outside that transaction is necessary but not sufficient.

## Data and tenant boundaries

Every hosted row, object key, queue lease, authorization decision, audit event, metric, and log must carry an organization boundary. The portable report remains tenant-neutral so it can be generated and validated offline; the result envelope supplies tenant and job binding.

Metadata-only evidence is the hosted default. Bounded evidence is an explicit organization policy with a hard maximum of 160 bytes in the initial contract. Private-key bodies remain prohibited in every mode regardless of policy.

Self-managed customers control storage, backup, encryption, retention, and data residency. Managed deployments offer explicit region and retention choices. Dedicated physical isolation supplements—not replaces—logical organization controls.

## Disconnected operation

Air-gapped releases require immutable image digests, signed scanner/ruleset bundles, local-registry mirroring, offline installation and license material, disabled mandatory telemetry, local identity/SMTP/storage integration, exportable support diagnostics with redaction, and documented upgrade/rollback. No correctness or startup path may depend on a public service.

## Evolution without drift

PostgreSQL relationship tables remain the initial cryptographic inventory and future knowledge-graph source. A separate graph store is justified only by measured transitive-query workloads. AI agents are added after evidence and policy contracts mature; they use explicit tools and cannot write readiness status, alter evidence, or execute arbitrary shell commands. See [Product principles](PRODUCT_PRINCIPLES.md).
