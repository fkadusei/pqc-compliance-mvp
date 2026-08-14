# MVP Threat Model

Primary assets are source code, cryptographic inventory, paths/snippets, policy integrity, and analyst trust. Adversaries include malicious repository content, compromised rule updates, an over-privileged CI job, and unintended report recipients.

| Threat | MVP control | Follow-up |
|---|---|---|
| Code execution from target | Read-only text scanning; no builds/imports | Sandbox workers |
| Secret/private-key exposure | PEM marker-first scanning; opaque key containers classified without opening; bounded evidence and canary tests | Entropy-aware redaction and centralized secret policy |
| Secret literal copied through semantic call facts | Native Java/JavaScript/TypeScript facts retain only algorithm-like string literals and replace other strings with `<redacted>`; canary regression tests | Apply equivalent structured redaction to every AST and lexical fallback |
| HTML/script injection | `html/template` contextual escaping | CSP for hosted UI |
| Path/symlink escape | Explicit root and skipped dirs | Canonical-root enforcement |
| Resource exhaustion | File/target byte caps, binary rejection, size-scaled native parse deadline, AST node/call/fact limits, allocation regression test, bounded CI fuzzing | Worker memory/time quotas |
| False assurance | No findings/errors resolve GRAY | Coverage metrics and signed policy |
| Permanent or abusive exception | Strict versioned suppressions require owner, justification, and non-expired date; private-key findings bypass suppression | Authenticated approval workflow and immutable audit log |
| SSRF from TLS scanner | Separate explicit command, exact host allowlist, pinned DNS, prohibited-range rejection, raw TLS with no redirects | Egress firewall and authorized target registry |
| Private key parsed as certificate input | Certificate scanner buffers/parses only `CERTIFICATE` PEM blocks and rejects all ambiguous automatic DER input | Streaming PEM fuzzing, safety suite, and report canaries |
| Rule supply-chain compromise | Rules embedded in binary | Signed bundles and audit trail |
| SQLite history disclosure | Opt-in local database, `0600` database/WAL/shared-memory modes, newly created directories use `0700`, private-key bodies are never stored | OS encryption, managed secrets classification, backup policy, service-layer authorization |
| History silently rewritten | Immutable scan rows include full report and point-in-time owner/platform snapshot; duplicate scan IDs are rejected | Signed reports and append-only centralized audit storage |
| Unbounded history retention | No background collection; explicit `history prune` accepts age and per-asset count controls | Organization retention schedules and automated audited deletion |
| Malicious or misleading manifest | Canonical-root enforcement, 2 MiB cap, no dependency installation/resolution, structured parse errors fail closed; declarations are CBOM-only | Sandboxed lockfile resolver and signed package intelligence |
| Private-key body read by certificate inventory | Bounded streaming PEM collector accumulates and decodes only `CERTIFICATE` blocks; DER fails closed without reads | Dedicated authorized DER certificate command if operationally required |
| Report disclosure or partial replacement | `0700` output directory, `0600` artifacts, temporary-file sync and atomic rename, explicit overwrite permission | Encrypted artifact store and signed report bundles |
| Browser submits arbitrary repository, credential, or path | Strict `ScanJob` references a governed integration, repository, ref, and immutable commit; unknown fields, clone URLs, credentials, and local paths are absent/rejected | Integration-specific authorization and short-lived token broker |
| Untrusted scan compromises control plane | API and scanner are separate processes; execution contract is data-only | Ephemeral non-root worker sandbox, read-only filesystem, seccomp, quotas, restricted egress, no container socket |
| Provider returns a different repository/commit or filesystem escape | Worker passes only the governed target, requires the provider to return the exact repository/commit, owns a private ephemeral destination, rejects a symlink root, and deletes only its exact generated child | Provider-specific Git object verification, short-lived scoped credentials, sandbox mount policy, and integration audit metadata |
| Source remains after scan or leaks during result upload | Worker removes the acquired workspace before signing and network submission; cleanup failure prevents publication | Ephemeral volume destruction verification and runtime/DLP telemetry without source content |
| Randomized ML-DSA retry changes signed content | Complete dual-signed submissions are durably stored before upload and exact objects are retried before new work | Production encrypted outbox, dead-letter policy, bounded retry/backoff, and operator recovery workflow |
| Outbox path or file substitution | Private single-process directory, identity-derived names, bounded strict JSON, `0600` regular files, atomic rename/sync, and symlink/public/unexpected-entry rejection | Dedicated encrypted volume, process lock, integrity monitoring, and storage quotas |
| Bearer credential forwarded by redirect or response exhausts worker | Worker HTTP client refuses redirects, requires HTTPS outside explicit loopback development, bounds time and response bytes, and strictly parses JSON | Workload identity/mTLS, egress allowlist, certificate pinning where required, rate limiting, and circuit breaking |
| Worker private-key disclosure | Private keys remain behind `HybridSigner`; jobs, reports, outbox, logs, and PostgreSQL contain no private key | Non-exportable KMS/HSM/Vault/platform keystore, attested workload identity, rotation, and signing audit |
| Cross-organization report injection | Hybrid submission is verified against the lease-bound organization-scoped ordered ML-DSA-65/Ed25519 key pair and current tenant/job/runner lease; envelope independently binds asset, target, rules, policy, and report | mTLS/workload identity and tenant-scoped PostgreSQL constraints |
| Mutable branch produces irreproducible evidence | Repository jobs require immutable commit SHA | Control plane resolves refs and records provider audit metadata before enqueueing |
| Runner falsifies completion time | Signed runner chronology must fit lease and deadline; server owns receipt/acceptance and job transitions | Trusted-time attestation where a higher assurance profile requires it |
| Source snippet leaves customer boundary unexpectedly | Hosted default is metadata-only; bounded mode has explicit 160-byte maximum and existing detector redaction | Organization evidence classification, DLP canaries, region/retention controls |
| Signature downgrade or key substitution | New leases require the exact distinct ordered `ML-DSA-65+Ed25519-v1` key pair; both signatures must verify and database foreign keys bind IDs to algorithms; the legacy endpoint cannot satisfy a hybrid lease | Remove the legacy endpoint after all pre-migration leases are drained or expired |
| Duplicate, stale, or reordered job delivery | Signed lease attempt, active-lease check, compatibility gate, exact signed-object receipts, content-conflict rejection, and terminal-state rejection | Transactional unique constraints and optimistic lease/job version checks in PostgreSQL |
| Tenant data appears in logs or metrics | Portable report is tenant neutral and envelope boundary is explicit | Structured tenant-safe logging, redaction tests, per-tenant storage/audit controls |
| Disconnected install depends on public service or unsigned update | Deployment architecture prohibits mandatory network dependencies | Signed offline image/rule bundles, local mirrors, offline upgrade/rollback testing |

Security review is required before enabling network scans or accepting untrusted repositories in a shared service.
