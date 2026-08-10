# Initial backlog

| ID | Priority | Work item | Acceptance signal |
|---|---:|---|---|
| PQC-001 | P0 | Extend schema validation into recurring CI artifacts | Every generated fixture/portfolio report validates and schema drift fails CI |
| PQC-002 | P0 | Harden private-key pre-reader | Fuzz/canary tests prove bodies never enter result evidence |
| PQC-003 | P0 | Add AST/Tree-sitter Go, Python, Java, JavaScript, and TypeScript adapters (complete through v0.18) | Calls resolved with file/line and fewer fixture false positives; C/C++ and C# remain |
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
| PQC-016 | P1 | Extract reusable scan engine | CLI and future workers call the same orchestration package with byte-for-byte equivalent report semantics |
| PQC-017 | P1 | Authenticate remote results and prevent replay | Leases, workload identity, compatibility, idempotency, server receipt time, and signed result design are tested |
| PQC-018 | P1 | Add organization-scoped PostgreSQL control plane | Single-tenant-first API persists authorized assets, immutable jobs/results, policy, owners, and audit events with tenant constraints |
| PQC-019 | P2 | Package portable deployment | Docker Compose evaluation and signed OCI/Helm/OpenShift paths support external Postgres/object storage and disconnected mirroring |
