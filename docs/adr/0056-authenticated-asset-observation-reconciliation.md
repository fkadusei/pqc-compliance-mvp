# ADR 0056: Authenticate before tenant-bound asset observation reconciliation

## Status

Accepted for the cloud-free foundation.

## Context

Continuous rescanning needs repository events and scheduled observations, but provider bodies are untrusted. Allowing a webhook to select an organization, integration, clone URL, credential, or scan policy would create tenant-confusion, SSRF, credential, and arbitrary-scan risks. Creating a job before replay and chronology checks are durable would also permit duplicate or lost scans.

## Decision

Separate the provider event from the normalized observation. The strict repository event contains only bounded target metadata and cannot carry tenant or integration identity. An injected authenticator verifies the complete delivery first and returns the authoritative organization/integration pair. The intake then stamps a strict tenant-bound observation, applies future-skew limits, and passes it to a deterministic reconciler.

Use the closed content-digest registry with SHA3-384 for observation and target-state identity. Key replay by organization, integration, and delivery. Exact retries return the original result; changed reuse conflicts. Reject older observations and equal-time conflicting target states. Emit only `NEW`, `CHANGED`, and `UNCHANGED` until durable time-window reconciliation exists.

Keep the initial processor bounded and in-memory for cloud-free tests only. Production persistence and targeted job creation must use one tenant-isolated transaction with a scan-intent outbox; the in-memory processor is not a production queue.

## Consequences

Provider adapters can be added without changing lifecycle logic, and tests need no cloud account or listener. Tenant identity cannot be spoofed in the event body, clone URLs and credentials have no contract field, and replay behavior is deterministic. Production webhook verification, PostgreSQL state, rate limits, backpressure, dead letters, audit, scheduling, and later lifecycle states remain explicit work rather than being implied by this foundation.
