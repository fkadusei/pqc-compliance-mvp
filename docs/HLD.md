# High-Level Design

For the governing invariants and synchronized state, start with the [Project Charter](PROJECT_CHARTER.md), [Current Status](STATUS.md), and [Traceability](TRACEABILITY.md). Open [Current Architecture V12](CURRENT_ARCHITECTURE_V12.html) for the compact completed-local/current-edge/planned-enterprise flow, or [Tabbed Production Architecture](PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) for separate system, native scan, imported evidence, and status views. Earlier current-state diagrams, including V3 through V11, remain historical snapshots.

## Purpose and scope

The MVP inventories cryptography and produces explainable readiness signals. Repository, public-certificate, and explicit public TLS scanning are the first trustable vertical slices. Containers, CI/CD, cloud, and Kubernetes are later collectors sharing the same normalized model.

## System context and components

```mermaid
flowchart LR
  U["Developer / Security analyst"] --> CLI["pqcscan CLI"]
  A["Asset owner directory (future)"] -. ownership .-> CLI
  CLI --> O["Reusable scan engine"]
  O --> R["Repository scanner"]
  O --> C["Public certificate scanner"]
  O -. explicit command .-> T["TLS endpoint scanner"]
  DB["Versioned CryptoDB"] --> R
  R --> N["Normalized findings + CBOM"]
  C --> N
  T --> N
  N --> P["Deterministic PQC policy"]
  N --> CL["Versioned classical + standards policy"]
  P --> J["JSON report"]
  P --> H["Standalone HTML report"]
  P --> S["Optional SQLite history"]
  CL --> J
  CL --> H
  CL --> S
  P -. authorized event .-> NTF["Notification service (future)"]
  NTF -. templated email .-> AO["Verified asset owner"]
```

The reusable engine selects scanners by target capability, aggregates coverage and errors, applies governed suppressions, invokes independent deterministic PQC and classical/standards policies, and constructs the normalized report. Scanners produce observations, never final compliance claims. CLI, worker, persistence, and presentation adapters remain outside the engine.

## Enterprise execution context

The local CLI remains the reference execution path. A future web application adds a control plane around the same engine rather than moving scanning into the browser or API process.

```mermaid
flowchart LR
  OA["Organization administrator"] --> CP["Control plane: UI, API, auth, policy, scheduler, audit"]
  CP --> Q["Leased job queue"]
  CP --> CB["Credential broker authorization"]
  Q --> MW["Managed ephemeral worker"]
  Q --> CC["Customer connector"]
	MW -. "heartbeat, cancel, failure" .-> CP
	CC -. "heartbeat, cancel, failure" .-> CP
  CI["Customer CI"] --> E["pqcscan engine"]
	ES["Customer security tools"] --> IG["Evidence ingestion gateway"]
  MW --> E
  CC --> E
  MW --> CB
  CB --> GH["Governed source provider"]
  E --> V["Validated result envelope"]
  V --> CP
	IG --> IE["Normalized imported evidence"]
	IE --> CP
  CP --> DB["PostgreSQL"]
  CP --> OS["Object storage"]
  CP --> AG["Immutable asset context + relationship catalog"]
  AG --> DB
```

Managed SaaS, dedicated managed, customer-cloud/BYOC, on-premises, air-gapped, hybrid connector, and CI modes share the same scanner, report, job, credential-authority, and result contracts. The browser creates authorized jobs; isolated workers acquire an immutable target and run the engine. Local tests use generated certificate authorities, loopback providers, and the same contracts. Portable TLS 1.3 mTLS authenticates runners and credential brokers, while provider-neutral lifecycle interfaces consume renewed certificates, trust bundles, and enrollment authority without restart. Provider-neutral custody contracts keep result, GitHub App, and TLS signing inputs under core control and verify provider output. Managed worker-result implementations now use pinned AWS KMS key ARNs or Google Cloud KMS CryptoKeyVersions for ML-DSA-65 and Ed25519 while leaving core contracts provider-neutral. A fail-closed Kubernetes baseline expresses the portable worker sandbox, immutable-image, encrypted-outbox, and default-deny network boundary. Separate Helm charts preserve the namespaced workload versus cluster-admission trust boundary and render standard Kubernetes plus OpenShift-compatible identities; each deployment must still qualify its concrete RuntimeClass, SCC behavior, storage, and exact provider/DNS/KMS egress. Production also supplies approved App/TLS and portable on-premises adapters, the PKI/SPIFFE issuer and enrollment integration, and durable audit. See [Helm packaging](../deploy/helm/README.md), [Local and production profiles](LOCAL_AND_PRODUCTION_PROFILES.md), [Portable deployment architecture](DEPLOYMENT_ARCHITECTURE.md), [Workload identity operations](WORKLOAD_IDENTITY_OPERATIONS.md), [Signing custody](SIGNING_CUSTODY.md), and [Product principles](PRODUCT_PRINCIPLES.md).

For the same-host worker-to-credential-broker hop, both processes now authenticate the other's kernel-reported Unix UID and primary GID before HTTP data is trusted. This is separate from broker-to-control-plane mTLS and from lease/capability authorization. Local tests may use one UID; production uses dedicated non-root worker and broker UIDs plus one restricted socket group.

Windows uses the same scanner, job, policy, credential, and result contracts. The project cross-compiles for Windows, while the local broker transport remains deliberately disabled until a named-pipe adapter can mutually validate binary service SIDs with restrictive ACLs and real Windows adversarial tests. See [Windows support plan](WINDOWS_SUPPORT.md).

## Data flow

1. The user explicitly supplies either a local repository path or an authorized TLS `host:port` target.
2. The repository scanner walks supported source files and skips dependencies/build metadata. Native syntax adapters extract crypto-relevant call facts for Python, Java, JavaScript/TypeScript, C/C++, and C# while Go uses its standard AST; bounded lexical adapters remain an explicit fallback. The certificate scanner separately buffers only public PEM `CERTIFICATE` blocks and rejects ambiguous DER automatically.
3. The scanner records discovered, scanned, deliberately skipped, unsupported, and failed file counts.
4. Versioned CryptoDB rules evaluate bounded searchable evidence and normalized semantic facts. Native semantic facts redact non-algorithm string arguments before entering the result model.
5. The manifest collector separately inventories recognized declared cryptographic libraries as CBOM components; declarations never become algorithm-use findings.
6. A marker-only pre-reader reports private-key containers without collecting key bodies.
7. Findings are grouped into a component-level CBOM.
8. The reusable engine applies governed suppressions, evaluates PQC readiness independently from the operation-aware classical and named NIST standards policies, uses coverage as an input to every aggregate decision, and constructs report schema 1.4.0. The engine supplies one report timestamp for reproducible certificate-validity decisions. Bounded operation and confidence annotations distinguish new protection from verification/legacy reads without allowing target text to define policy behavior. RSA-2048 can be classical GREEN while PQC RED; MD5 can be classical RED while not being a PQC risk.
9. The CLI adapter writes JSON and offline HTML and optionally persists SQLite history. No telemetry occurs; network access exists only for the explicit TLS command.

For hosted execution, the control plane resolves a governed repository integration/ref to an immutable commit, selects content-addressed rules and policy plus an evidence mode, and enqueues a versioned `ScanJob`. It can register immutable tenant-scoped policy documents and separate immutable asset attributes/relationships. The 30-type relationship catalog is visible to administrators and future dashboards; context records retain provenance and validity but cannot select targets, trigger scans, traverse automatically, or affect findings/readiness. New profile and context identities use a server-selected SHA3-384 digest; a closed algorithm-labelled registry preserves legacy verification without permitting tenant-selected downgrade or unknown-algorithm fallback. A compatible runner requests a lease with the exact ordered ML-DSA-65 and Ed25519 public-key IDs for private keys it controls. PostgreSQL validates and binds that pair to the tenant/job/runner lease, creates a 256-bit repository-acquisition capability, returns it once, and stores only its SHA3-384 digest. The supervised worker propagates the exact organization/runner/job/lease/attempt/target authority to an acquisition adapter, heartbeats the exact active lease, applies operator-owned runtime/workspace/outbox quotas, independently inspects completed provider materializations, scans a private ephemeral workspace, honors cancellation, deletes source before publication, validates the result, creates an immutable canonical signing plan, verifies both custody-provider signatures against pinned public keys, and durably stores the exact signed object before upload. For GitHub, a separately authenticated credential broker redeems that authority through the control plane before requesting one repository, contents-read provider token; its cache is isolated by complete lease authority, and every custody-produced App JWT signature is checked against its pinned RSA public key. Closed failure classifications atomically requeue eligible attempts or transition them to `FAILED`/`DEAD_LETTERED` without storing raw errors. Minimal probe endpoints expose only aggregate fixed-vocabulary health and counters. Executable adapters cover allowlisted local Git and governed GitHub API acquisition. GitHub repository mappings are operator-owned, exact commit/tree/blob identities are checked, and provider redirects are refused. The worker runs one lease cycle at a time with bounded polling, backoff, shutdown, and pending-result recovery. The API derives tenant and runner identity from authentication, reloads authoritative job/lease/key state, requires both signatures, and atomically stores the full submission, signer-bound receipt, terminal state, closed lease, and audit event. No new Ed25519-only leases are issued; the legacy endpoint remains solely for pre-migration leases. Failed jobs never masquerade as successful empty reports.

Continuous discovery begins outside the scanner and job contracts. A provider-neutral HTTP boundary delegates to a configured adapter; the GitHub adapter verifies the exact HMAC-SHA-256 body, delivery/event headers, unique JSON keys, and installation/repository mapping before stamping organization, integration, governed asset, repository, full ref, immutable commit, and server UTC time. Bodies/signatures are memory-only. Bounded concurrency and post-authentication tenant quotas protect intake without letting invalid traffic spend tenant quota. The deterministic reconciler implements exact replay plus `NEW`, `CHANGED`, and `UNCHANGED`. PostgreSQL serializes delivery and governed-asset decisions, verifies normalized records and SHA3-384 identities, and atomically stores the immutable forced-RLS observation plus one immutable `PENDING` intent for `NEW` or `CHANGED`; `UNCHANGED` and replay create no work. The intent cannot choose policy, rules, execution mode, owner, credentials, or network location. The governed dispatcher reloads the observation, current asset/owner, latest append-only dispatch configuration, exact repository mapping, active compatible policy, ruleset, evidence and execution mode. It creates one immutable deterministic `ScanJob` and outcome, records a fixed rejection, or appends a fixed-code bounded recovery attempt. Capped deterministic backoff gates retry eligibility; exhaustion creates one immutable dead-letter outcome. A separate append-only lifecycle boundary lets an organization administrator bind a bounded cadence, freshness thresholds, authenticated integration, and scope to one governed asset. Server-time reconciliation derives `AWAITING`, `CURRENT`, `STALE`, or `MISSING`; missing means expected evidence is absent and never implies GREEN or asset deletion. `RETIRED` requires a unique authenticated administrator request with a closed reason, blocks new observation and dispatch authority, and is never timer- or provider-controlled. A separate organization-bound `pqcscan-controller` workload calls only the one-transition endpoint with `{}`. It uses static loopback authentication for evaluation or exact TLS 1.3 mTLS/SPIFFE authentication, runs one bounded cycle at a time, and has no schedule, retirement, provider, policy, scan, remediation, or database authority. Multiple replicas coordinate through the existing serializable append-only transaction rather than a second durable lease. Broader approved collectors remain planned.

Organizations that prohibit scanner access can instead submit a strict digest-bound external-evidence envelope. Reviewed adapters currently project PQCScan report 1.4, SARIF 2.1.0, and CycloneDX 1.6 JSON into safe observations. The gateway records acquisition type, source product/version/integration, target/revision, collection time, trust, visibility, and content identities. It recomputes deterministic posture and persists only normalized output. Imports are customer-attested and partial: known problems can be RED/YELLOW, but absence of problems cannot produce GREEN. Native hybrid-signed results and external imports remain separate provenance paths. The worker release boundary produces a multi-architecture OCI digest with SPDX SBOM, maximum BuildKit provenance, and keyless workflow/tag-bound Cosign verification. A separate Sigstore policy binds Kubernetes admission to that exact repository/workflow/tag authority and denies unmatched images; positive and negative private-registry admission are qualified locally. Split Helm charts now carry the reviewed worker and admission contracts into Kubernetes and OpenShift-compatible rendered profiles, while production controller and live-platform qualification remain open. Profile composition/activation, comparable external coverage certification, vendor-specific adapters, bounded relationship list/query/import workflows, importer workload identity, live qualification of managed result custody plus concrete App/TLS and portable on-premises custody, site-specific sandbox/egress qualification, observability, and the UI are still pending. See [External evidence ingestion](EXTERNAL_EVIDENCE_INGESTION.md).

The authenticated repository collector extends that core without broadening worker authority. A distinct `repository-collector` workload asks only for the next due run; the control plane derives one five-minute immutable authority from the latest administrator lifecycle and dispatch configurations. An independent credential-broker identity redeems that exact active run before a mapped GitHub App issuer requests one repository with `contents:read`. The supervised collector resolves one exact ref, submits only the normalized observation through its authenticated control-plane route, and closes immutable COMPLETE/FAILED coverage. Migration 020 stores authority, coverage, and secret-free audit under forced RLS; completed or expired runs cannot obtain credentials or add observations. Migration 021 adds administrator-only, identifier-free 24-hour aggregate telemetry, exact-run fixed-code inspection, and one append-only recovery request per failed run. Recovery never reopens a run: it revalidates unchanged current lifecycle/dispatch scope, cadence and retirement, refuses overlapping authority, and creates a fresh five-minute authority for the same collector and exact target. Local loopback and static identity remain evaluation adapters. Production collector/broker packaging and peer identity, approved workload issuance, authenticated telemetry transport, HA, and live GitHub denial/rotation/egress evidence remain separate qualification work.

TLS validates the exact host allowlist, resolves once, rejects any prohibited address, dials the validated address directly, and uses the requested name for SNI and certificate verification. Repository scans never invoke it.

Migration 022 replaces the webhook path's process-local quota with one tenant/integration forced-RLS PostgreSQL admission row shared by every API replica. The GitHub adapter resolves only currently valid opaque webhook-secret references: one active version and at most one previous version with no more than 24 hours of overlap. Fresh secret copies, bodies, and signatures remain memory-only and are zeroed after verification. Clock rollback, custody failure, malformed material, and rate-store failure fail closed. The only concrete resolver in this slice is explicitly `development_file` and evaluation-only; production requires an approved managed or on-premises resolver with authenticated rotation, revocation telemetry, and audit correlation and may not fall back to the development adapter.

## Trust boundaries

- **Untrusted target content:** file names and content cannot drive execution; HTML uses contextual escaping.
- **Scanner process / host:** the local process inherits user read access and must be run least-privileged.
- **Rules supply chain:** embedded rules are trusted build inputs; future remote bundles require signatures and rollback protection.
- **Network boundary:** no repository scan connects externally. TLS collection is a separate explicit command with exact allowlisting, pinned DNS, address classification, and bounded deadlines.
- **Output boundary:** reports can contain source snippets, paths, and owner data. Local artifacts use private permissions and atomic per-file publication; encrypted centralized storage remains an enterprise concern.
- **Ownership boundary:** owner names, teams, and emails are personal/directory data. The scanner only records them; future synchronization and email delivery require separate authorization and retention controls.
- **Asset-context boundary:** organization attributes and relationships come from authenticated administrators or governed imports, not scanned content. They are same-tenant, immutable, bounded, provenance-bearing descriptions and cannot authorize targets, execute queries, trigger notifications, or alter readiness.
- **Control/scan boundary:** the API never scans untrusted content. Workers run separately with non-root identity, private ephemeral workspaces, resource limits, restricted egress, and no container socket.
- **Worker authority boundary:** jobs contain governed target references but no clone URL, credential, or local path. Provider credentials and private signing keys remain behind separate injected interfaces; the source workspace is removed before signing or upload.
- **Credential authorization boundary:** a private socket alone is not authority. The broker must authenticate independently and redeem the exact tenant/runner/job/lease/attempt/repository/commit capability against current PostgreSQL state. Plaintext capabilities remain memory-only; cancellation denies new redemption.
- **Workload-identity boundary:** runner and broker API calls may use TLS 1.3 mutual authentication. Authority comes only from one verified, enrolled SPIFFE URI SAN and an exact SHA-384 certificate fingerprint; request bodies, headers, and local configuration cannot assert a different tenant or role. Bearer and mTLS workload authority cannot be mixed on the same request. Complete replacement snapshots are validated before publication, identity and trust domain remain pinned, last-known-good use is bounded, and enrollment removal is enforced per request without API restart.
- **Retry boundary:** the complete dual-signed result is persisted privately before upload and exact bytes are retried. Randomized ML-DSA claims are never re-signed under the same idempotency key.
- **Lease-lifecycle boundary:** administrator cancellation is intent until an authenticated worker heartbeat closes the running lease. Renewal and classified failure reports bind the exact tenant/runner/job/lease/attempt; raw errors and client-selected terminal states are not accepted.
- **Resource-governance boundary:** only operator configuration can reduce runtime/workspace/outbox limits; jobs cannot select or expand them. Provider extraction limits are rechecked at the generic acquisition boundary, and container limits remain defense in depth.
- **Observability boundary:** liveness/readiness and metrics expose fixed aggregate state only. Tenant, asset, owner, repository, job, lease, target, credentials, snippets, paths, and raw errors are prohibited from probe output and labels.
- **Organization boundary:** every hosted authorization, row, object, queue lease, audit event, metric, and log is tenant scoped. The portable report stays tenant neutral; the result envelope binds it to an organization.
- **Job authority boundary:** hosted jobs reference authorized integrations and immutable commits. Clone URLs, credentials, local paths, and arbitrary TLS destinations are not accepted from the browser.
- **Result authority boundary:** a report is not trusted merely because its JSON is valid. New acceptance requires the current lease attempt, its exact organization-scoped ordered ML-DSA-65/Ed25519 key pair, both valid signatures, compatible versions, server receipt within the lease, and one atomic idempotency/terminal-state transaction. Neither component can be removed or substituted.
- **Signing-custody boundary:** core code constructs the only canonical result and JWT inputs, pins public key identity, and verifies every provider response before use. A provider's non-exportable declaration is configuration evidence, not attestation; concrete adapters still require security approval, least privilege, audit, rotation, and revocation controls.
- **Imported-evidence boundary:** an authenticated administrator may submit customer-generated evidence, but cannot select tenant, trust tier, visibility tier, mappings, or final status. The source payload is not stored; only reviewed normalized fields survive. Imported safe-only evidence cannot produce GREEN and is never labelled as a native signed scan.

## Deployment assumptions

The local scanner remains a single Go CLI on a trusted analyst workstation or ephemeral CI runner. Results stay on local disk unless explicitly uploaded by a future worker. SQLite history is explicit and optional: JSON/HTML remain the default, while `--database` transactionally stores normalized facts and the immutable report snapshot. The comparison component reads two snapshots for the same asset and produces a derived JSON delta without mutating history.

The hosted target is a portable modular control plane, separate worker, isolated credential broker, evidence ingestion gateway, PostgreSQL, and optional S3-compatible object storage. The organization-scoped schema, row-level policies, exact-pair hybrid leases, heartbeat/cancellation/failure lifecycle, dual-signature result transaction, external normalized-import records, development Compose database, local authenticated HTTP service, supervised repository worker, local-Git and governed GitHub API acquisition, exact-repository/read-only GitHub token issuance, operator resource policy, minimal probes, hardened evaluation worker image/profile, TLS 1.3 runner/broker mTLS authentication, provider-neutral certificate/trust/enrollment hot reload, verified non-exportable-signing contracts, AWS plus Google Cloud KMS result-signing adapters, the first independently verified signed development worker image, local fail-closed Cosign v3 bundle admission, and split Kubernetes/OpenShift-compatible Helm packaging are implemented. Static bearer files, development signing seeds, the broker's evaluation RSA file, exportable TLS key files, and the evaluation container are not production identity, key custody, or isolation. The worker does not hold the GitHub App private key. Production OIDC for users, importer identity, an approved workload-certificate issuer/enrollment integration, authorized live cloud qualifications, approved concrete non-exportable TLS/App and portable on-premises result adapters, attestation policy, immutable identity audit, restricted egress, production controller/air-gap qualification, live orchestrator qualification, and independent production release approval remain. Provider-specific managed services remain adapters, and correctness cannot require public internet access.

Mutual worker/broker Unix peer identity is also implemented through a provider-neutral verifier with Linux, macOS, and FreeBSD adapters; unsupported systems fail closed. This proves the configured local operating-system accounts, not executable provenance, so dedicated production identities and sandboxing remain required.

## Security principles

- Inspect only private-key header markers, stop before body processing, and never persist key bodies or fingerprints; certificate collection is public metadata only.
- No execution of scanned code, dynamic imports, or implicit network access.
- Bound file sizes, evidence size, recursion scope, timeouts, and future network destinations.
- Default to GRAY when coverage is absent or incomplete; known vulnerable findings still resolve RED, while mixed classical/PQC inventory resolves YELLOW.
- Keep collection separate from policy and AI. PQC, classical, standards, and coverage decisions must be reproducible, independently explainable, and auditable.
- Never collapse “quantum-vulnerable,” “classically weak,” and “disallowed under a named profile” into one status. Unknown parameters or incomplete coverage prevent GREEN.
- Treat suppressions as governed policy inputs with owner, justification, and expiry; preserve suppressed evidence and never suppress private-key findings.
- Minimize stored evidence, escape report content, and make rule versions visible.
- Keep notification delivery outside the scanner. Sending requires an authenticated actor, verified recipient, policy check, rate limit, approved template, delivery status, and immutable audit event.
- Model an assigned owner as a named person with a validated email. Record platform context and generate last-scanned timestamps inside the scanner rather than trusting caller-provided scan dates.
- Default hosted evidence to metadata only. Bounded snippets require explicit policy and remain capped; private-key bodies are prohibited in every mode.
- Resolve mutable repository refs before enqueueing and evaluate only an immutable commit with versioned rule and policy digests.

## MVP to enterprise

The reusable engine is the shared collection/report core for CLI and authenticated worker adapters. `ScanJob`, `HybridResultSubmission`, the worker orchestration boundary, and the PostgreSQL repository provide the versioned hosted seam without changing current CLI behavior. Local invocation evolves to queued jobs; embedded rules to signed governed bundles; JSON artifacts to SQLite and then the organization-isolated PostgreSQL service; local outputs to signed attestations and APIs. New scanners remain plugins against the normalized contract. Enterprise capabilities add RBAC/SSO, KMS, collectors, scheduling, observability, and HA without moving compliance logic into generative AI.

## Current validation boundary

The current boundary extends the v0.24 authenticated HTTP adapter and v0.23 PostgreSQL foundation with exact-pair hybrid leasing and acceptance, authenticated lease renewal/cancellation/classified-failure transitions, the supervised single-concurrency repository worker, immutable policy registration, immutable asset context, partial customer-attested external imports, TLS 1.3 runner/broker workload authentication, and provider-neutral workload-certificate lifecycle consumption. Unit and live integration tests cover credential/role confusion, tenant/runner mismatch rejection before storage, server-authored job authority fields, strict body/media limits, catalog/type validation, provenance impersonation, immutable relationship/import conflicts, same-tenant references, checksummed migrations, default-deny RLS, governed asset/job/key creation, external status override, unmapped rules, source/target binding, secret-canary stripping, algorithm/order substitution, revoked keys, downgrade attempts, component tampering, atomic persistence, heartbeat authority/chronology, cancellation during active scans, raw-error rejection, retry/dead-letter idempotency, local and GitHub acquisition identity/traversal/special-entry/object-substitution rejection, exact repository/read-only installation-token scope, JWT/signature/redirect/secret controls, cleanup-before-upload, evidence enforcement, durable exact-object retry, bounded supervisor backoff/shutdown, concurrent lease/token retries, generated-CA mTLS handshakes, certificate and trust-root rotation, exact identity pinning, overlap and revoke-all enrollment, tenant/role derivation, bounded provider failure, and bearer/mTLS separation. Static control-plane bearer files, exportable TLS key files, the broker's development RSA file, development result-signing seeds, and administrator bearer authentication for imports are not production identity, provider access, custody, or sandbox isolation. Scanner portfolio success remains fixture regression evidence; it does not prove whole-program data-flow completeness, dynamic runtime use, function-pointer/reflection resolution, comparable external coverage, or correctness of every unsupported-language/vendor fallback.

The local identity test boundary additionally covers mutual accepted UID/GID credentials, substituted-peer denial before handler access, non-Unix refusal, generic error redaction, and continued broker availability after a denied connection.
