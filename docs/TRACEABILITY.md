# Architecture and delivery traceability

This index connects product invariants to architecture, decisions, implementation, validation, and remaining work. It is intentionally concise; detailed evidence remains in the linked documents and tests.

| Capability or invariant | Governing design | Primary implementation | Validation evidence | Current status / remaining work |
|---|---|---|---|---|
| Project governance and drift control | [Charter](PROJECT_CHARTER.md), ADR 0058 | `AGENTS.md`, repository-local skills, governance test | `make test-governance`, CI, versioned architecture snapshots | Built; semantic review remains required |
| Deterministic posture; AI cannot decide status | [Charter](PROJECT_CHARTER.md), [Product principles](PRODUCT_PRINCIPLES.md), ADR 0002 | `internal/policy`, `internal/classical`, `internal/engine` | Policy, report, history, and portfolio tests; [Validation](VALIDATION.md) | Built; signed policy activation remains |
| Private keys never enter the platform | Charter, HLD trust boundaries, ADRs 0005/0012/0016 | Repository and certificate collectors, evidence policy, import normalization | Private-key canaries, fuzzing, schema and report leak tests | Built invariant; retain for every collector |
| Portable local-first scan core | HLD, LLD, ADRs 0001/0003/0023/0026 | `cmd/pqcscan`, `internal/engine`, SQLite adapter | `make test-local`, portfolio suite, platform builds | Built |
| Semantic repository inventory | LLD scanner contracts, ADRs 0004/0006/0007/0022/0025 | `internal/detector`, repository scanner | Race, cgo-disabled, fuzz, fixtures, allocation tests | Built for reviewed languages; deeper dataflow remains |
| Public certificate and explicit TLS inventory | HLD/LLD, ADRs 0016/0017 | Certificate/TLS scanners | Parser fuzz, private-key exclusion, SSRF/allowlist tests | Built |
| Tenant-scoped hosted control plane | HLD/LLD, ADRs 0028/0029 | `internal/controlplane`, `internal/storage/postgres` | `make postgres-test`, RLS and HTTP lifecycle tests | Foundation built; production user identity/observability remain |
| Lease-bound hybrid result authority | ADRs 0030/0031 | `internal/execution`, PostgreSQL acceptance | Tamper, downgrade, replay, revocation, concurrency tests | Built; production custody qualification remains |
| Isolated supervised worker | ADRs 0032/0038/0040/0041 | `cmd/pqcscan-worker`, `internal/worker` | `make test-local`, deployment-policy and lifecycle tests | Built/evaluation; live platform qualification remains |
| Governed repository acquisition | ADRs 0042/0043/0044/0047 | Worker acquisition, credential broker, control-plane authorization | Cloud-free end-to-end, object-substitution, scope, peer-identity tests | Foundation built; production App custody/identity remain |
| Provider-neutral workload and signing custody | ADRs 0045/0046/0048/0049/0050 | `internal/workloadidentity`, signing providers, worker adapters | `make test-workload-identity`, `make test-signing-custody`, optional live gates | Contracts built; live and on-premises qualification remain |
| Signed worker supply chain and deployment | ADRs 0051/0052/0053/0054 | `deploy/release`, Kubernetes policy, Helm charts | Release, deployment, Helm, and local admission gates | Locally qualified; production controller/platform work remains |
| External evidence remains distinct and fail closed | ADR 0039 | `internal/evidenceimport`, control plane, PostgreSQL | Schema, adversarial, normalized-only and live PostgreSQL tests | Foundation built; production importer lifecycle remains |
| Extensible governed asset context | ADR 0037 | `internal/assetgraph`, API, PostgreSQL | Catalog/schema/RLS/replay tests | Foundation built; bounded queries/imports/custom governance remain |
| Continuous discovery observations | ADR 0056 | `internal/discovery` | `make test-discovery`, fuzz and concurrency tests | Built |
| Durable observation and scan-intent outbox | ADR 0057 | PostgreSQL migration 015 and repository adapter | Docker-local replay/chronology/RLS/concurrency tests | Built |
| Governed scan-intent dispatch | Charter, HLD/LLD discovery flow, ADR 0059, `CONTINUOUS_DISCOVERY.md` | `internal/dispatch`, organization-admin API routes, migration 016 and PostgreSQL dispatcher adapter | API authority tests, unit/adversarial/race tests, plus Docker-local concurrency, RLS, immutability, idempotency, policy and rejection lifecycle | Built and locally qualified |
| Authenticated discovery ingress and dispatch recovery | Charter, HLD/LLD discovery flow, ADR 0060, `CONTINUOUS_DISCOVERY.md` | `internal/discovery` provider/HTTP adapters, `cmd/pqcscan-api` strict hook configuration, migration 017, PostgreSQL recovery adapter | Provider HMAC/mapping/ambiguity/body/rate/backpressure/leakage adversarial tests, recovery unit/migration tests, and Docker-local migration/RLS/scheduling/automatic-retry/dead-letter/authenticated lifecycle pass | Built and locally qualified |
| Scheduled discovery visibility lifecycle | Charter, HLD/LLD discovery flow, ADR 0061, `CONTINUOUS_DISCOVERY.md` | `internal/discovery` lifecycle evaluator, control-plane administrator routes, PostgreSQL migration 018 and lifecycle adapter | Boundary/config/authority/retirement unit and race tests plus Docker-local migration, transition, recovery, retirement, pending-intent, RLS, immutability, governed-dispatch, and authenticated-API lifecycles | Built and locally qualified; deployable scheduler/controller remains |
| Remediation planning and impact simulation | Charter, TODO/roadmap | Not implemented | Future deterministic simulation and adversarial tests | Planned; read-only first |
| Controlled remediation execution | Charter, TODO/roadmap | Not implemented | Future approval, canary, rollback and post-verification evidence | Deliberately deferred |

## Maintenance rule

Update this table in the same pull request when a capability changes architectural status, gains a new governing ADR, moves packages, adds a qualification gate, or changes its remaining production boundary.
