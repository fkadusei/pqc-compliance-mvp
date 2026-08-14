# ADR 0041: Worker resource governance and minimal probes

- Status: accepted
- Date: 2026-08-14

## Context

Lease renewal prevents accidental duplicate execution but does not bound a healthy-looking worker that consumes excessive time, disk, files, memory, or processes. Provider adapters also cannot be the only quota boundary. Operations needs liveness/readiness and metrics, but identifiers and raw errors can expose customer topology or secrets through a broadly scraped interface.

## Decision

Use one operator-owned `ResourcePolicy` with a cooperative per-job wall-clock limit plus workspace and outbox count/byte limits below compiled hard ceilings. Jobs cannot carry or expand these values. Bound immutable Git tree metadata, enforce repository limits during blob extraction, and independently bound files and directories while walking the completed private workspace at the acquisition boundary. Establish total outbox usage from metadata and deserialize only the next pending result. Treat runtime exhaustion as the paired closed classification `RESOURCE_GOVERNANCE/JOB_RUNTIME_EXCEEDED` and retain no raw error. Require every adapter to honor cancellation, while relying on the external container or workload deadline to terminate a faulty non-cooperative adapter.

Expose only fixed `GET|HEAD` liveness, readiness, and aggregate metric endpoints. Metric event labels come from a closed internal vocabulary and never contain tenant, asset, owner, repository, job, lease, target, credential, or raw error data. Require explicit opt-in for non-loopback worker probe binding.

Provide a hardened evaluation container with a non-root user, read-only root, no-new-privileges, no capabilities, no-exec tmpfs workspace, bounded CPU/memory/PIDs, and explicit mounts. This is defense in depth, not a claim of production isolation.

## Consequences

Resource excess fails closed and cleans acquired source. Operator policy is portable across managed, connector, CI, on-premises, and air-gapped modes without changing scanner plugins or job schemas. Container limits complement rather than replace in-process limits. Production still requires restricted egress, workload identity/mTLS, short-lived provider credentials, non-exportable signing, encrypted durable storage, signed images, and orchestrator policy.
