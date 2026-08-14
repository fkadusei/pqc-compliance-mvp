# ADR 0038: Supervised single-concurrency worker first slice

## Status

Accepted

## Context

ADR 0032 defined safe lease/acquire/scan/clean/sign/outbox/upload interfaces but left them executable only through tests. A service process must avoid overlapping leases, retry storms, unbounded shutdown, sensitive logs, browser-controlled source locations, and accidental presentation of development credentials as production identity or key custody.

## Decision

Add `pqcscan-worker` as a separate executable with a reusable `worker.Supervisor`.

- One process invokes exactly one `RunOnce` call at a time. Scale-out uses multiple independently identified replicas rather than in-process parallelism.
- A successful result immediately advances to the next cycle; an empty queue waits a bounded jittered poll interval; transient errors use bounded exponential backoff; a configured consecutive-failure limit terminates the process for orchestrator restart and alerting.
- Shutdown stops new leases, allows one active cycle a configured grace interval, then cancels it and waits one final bounded abort interval.
- Lifecycle observation is structured and deliberately excludes raw errors because provider or transport errors can contain operational secrets.
- The initial target adapter is an explicit local Git allowlist. It accepts only governed IDs and immutable commits, performs no network operation, exports no Git metadata, and rejects unsafe archive entries and expansion.
- The initial token source is a rotating private file. The initial hybrid signer is explicitly `development_file`; production KMS/HSM/Vault/platform-keystore adapters remain required.
- Configuration names the adapter type. Unknown or production-looking alternatives fail closed rather than falling back to development behavior.

## Consequences

- The complete worker data path is now a real independently deployable process for local integration and controlled evaluation.
- One-job concurrency gives clear workspace, outbox, lease, shutdown, and resource ownership. Higher throughput comes from horizontal replicas after production isolation exists.
- Local mirror acquisition makes on-premises and air-gapped testing possible without prematurely implementing provider credential flows.
- This slice does not claim production readiness. A long scan can still outlive a lease because heartbeat renewal is not implemented, and failures cannot yet transition jobs explicitly. Production identity/key custody, provider-specific short-lived credentials, sandbox quotas, metrics, packaging, heartbeat/cancellation, and failure/dead-letter APIs remain P0.

## Alternatives rejected

- **Lease multiple jobs in one process immediately:** complicates cancellation, resource isolation, retry ownership, and capacity control before one complete lifecycle is operational.
- **Accept clone URLs or paths in jobs:** bypasses governed integrations and creates SSRF, path-confusion, and credential-forwarding risks.
- **Log raw cycle errors:** can expose URLs, provider details, local paths, or credential-adjacent text.
- **Treat local seed files as production signing:** collapses the non-exportable key-custody requirement and misrepresents evaluation controls.
- **Block forever during shutdown:** prevents reliable orchestration and can strand deployments indefinitely.

