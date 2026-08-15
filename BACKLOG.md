# Initial backlog

| ID | Priority | Work item | Acceptance signal |
|---|---:|---|---|
| PQC-001 | P0 | Extend schema validation into recurring CI artifacts | Every generated fixture/portfolio report validates and schema drift fails CI |
| PQC-002 | P0 | Harden private-key pre-reader | Fuzz/canary tests prove bodies never enter result evidence |
| PQC-003 | P0 | Add AST/Tree-sitter semantic adapters (complete through C/C++ and C# in v0.20) | Calls resolve with file/line, reviewed aliases/constants, explicit confidence, and portable fallback |
| PQC-004 | P0 | Implement public certificate scanner | Bounded public PEM certificate metadata only; private-key blocks discarded and ambiguous DER rejected |
| PQC-005 | P1 | Implement opt-in TLS scanner | Bounded probes, allowlist, SNI, no implicit network access |
| PQC-006 | P1 | Add semantic coverage and confidence | Reports distinguish parsed calls, strings, comments, and fallback matches |
| PQC-007 | P1 | Add SQLite repository | Versioned migrations and local scan history |
| PQC-008 | P1 | Add SARIF and CI exit policy | Configurable thresholds and documented exit codes |
| PQC-009 | P2 | Manifest/library scanner (direct declarations complete in v0.17) | Go, Node, Python, Maven/Gradle, NuGet, and Cargo dependencies inventoried; lockfiles/transitives remain |
| PQC-010 | P2 | Signed rule bundles | Signature and schema verified before activation |
| PQC-011 | P0 | Enforce canonical repository root and symlink policy | Scanner cannot read outside the authorized target root |
| PQC-012 | P1 | Separate code/comment/string evidence | AST-backed confidence distinguishes active calls from descriptive text |
| PQC-013 | P0 | Preserve scanner-first product principles | Architecture traceability prevents AI/UI/infrastructure from bypassing discovery, evidence, and deterministic policy gates |
| PQC-014 | P0 | Define portable enterprise deployment profiles | One control-plane/worker design covers SaaS, dedicated, BYOC, on-premises, air-gapped, connector, and CI modes without product forks |
| PQC-015 | P0 | Version ScanJob and ScanResultEnvelope | Strict schemas bind organization, immutable target, rules/policy, evidence, runner, and report; credentials/paths are rejected |
| PQC-016 | P1 | Extract reusable scan engine (complete in v0.21) | CLI and future workers call the same orchestration package with equivalent normalized report semantics |
| PQC-017 | P1 | Authenticate remote results and prevent replay (hybrid acceptance complete in current unreleased slice) | New leases bind an exact ordered ML-DSA-65/Ed25519 pair; all-of verification, compatibility, idempotency, server receipt time, and downgrade rejection are tested |
| PQC-018 | P1 | Add organization-scoped PostgreSQL control plane (storage v0.23; authenticated API v0.24; hybrid acceptance and runner/broker mTLS lifecycle current) | Authenticated single-tenant-first API uses tenant-scoped assets, jobs, leases, algorithm-bound keys, hybrid results, receipts, audit storage, exact certificate-bound workload authority, and provider-neutral hot reload without exposing PostgreSQL directly; user OIDC and an approved issuer/enrollment integration remain |
| PQC-019 | P2 | Package portable deployment | Docker Compose evaluation and signed OCI/Helm/OpenShift paths support external Postgres/object storage and disconnected mirroring |
| PQC-020 | P0 | Separate classical and standards posture from PQC readiness (baseline complete) | Reports independently explain quantum risk, classical strength, named-profile status, and evidence coverage without cross-dimension status mutation |
| PQC-021 | P0 | Harden operation-aware classical policy (bounded baseline complete) | KDF/RNG/MAC/tag/nonce/IV/certificate-use rules and legacy-use contexts fail closed under parameter uncertainty; deeper dataflow remains bounded follow-up |
| PQC-022 | P0 | Define extensible asset relationships (schema/catalog/API/storage foundation complete) | Tenant-scoped typed directed relationships carry provenance, validity, and optional attributes without changing scanner plugin contracts; bounded list/query, custom-type governance, and import workflows remain |
| PQC-023 | P0 | Define organization policy profiles (registration contract complete) | Immutable versioned thresholds, effective dates, advisory/enforced mode, closed crypto-agile content identity, compatibility gates, tenant isolation, and audit events precede profile composition or activation |
| PQC-024 | P0 | Complete production worker lifecycle (GitHub adapter, lease-authorized token issuer, resource hardening, portable mTLS, and hot reload complete) | Approved certificate issuer/enrollment integration, non-exportable TLS/App/result signers, provider revocation telemetry, restricted egress/production sandbox policy, immutable audit, authenticated observability, and signed packaging pass end-to-end tests; exact active-lease/repository/read-only authorization, governed GitHub acquisition, runner/broker TLS 1.3 identity and lifecycle consumption, lease lifecycle, quotas, generic inspection, probes, hardened evaluation container, and local release gates already pass tests |
| PQC-025 | P0 | Add agentless external evidence ingestion (foundation complete) | Explicit acquisition/source/trust/visibility provenance, strict PQCScan/SARIF/CycloneDX adapters, deterministic no-external-GREEN evaluation, normalized-only tenant storage, immutable audit, API, and adversarial/live tests precede signed importer identity, quarantine, vendor mappings, and comparable coverage |
