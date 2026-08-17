# ADR 0084: API and PostgreSQL outage and recovery

## Status

Accepted for local qualification.

## Context

The normal discovery topology had proved authenticated traffic, renewal, and revocation, but not loss of its PostgreSQL authority dependency. The API must stay live while becoming unready, and controller and collector processes must neither exit immediately nor continue advertising readiness when their authenticated control-plane cycles fail. Recovery must reuse existing PostgreSQL and mTLS authority without replaying target content, inventing work, or broadening workload credentials.

## Decision

Keep PostgreSQL as the sole hosted authority and add no secondary queue, cache, or fallback store. API liveness remains process-only while readiness uses a bounded PostgreSQL ping. Controller and collector supervisors use their existing bounded request timeouts, capped backoff, and consecutive-failure exit limits. A failed cycle makes workload readiness unavailable and emits only a fixed `cycle_failed` event with a count and delay. The next authenticated successful cycle restores readiness and resets the count.

The collector now exposes the same fixed, identifier-free lifecycle observation model as the controller. Events contain no tenant, asset, repository, provider body, credential, private key, local path, or raw dependency error. PostgreSQL loss does not authorize provider access or create a successful empty result.

A disposable local gate stops PostgreSQL under the running API, controller, collector, and broker. It requires API liveness, API/controller/collector unready state, continued process supervision, bounded closed events, PostgreSQL restart, and resumed authenticated no-work cycles without restarting any application process. The broker remains running but its own request-path outage/recovery is a separate slice because this drill issues no provider credential.

## Consequences

- Dependency health is visible without leaking authority-bearing identifiers or errors.
- Temporary PostgreSQL loss does not require workload restart or introduce an alternate authority source.
- The locally qualified gate does not prove PostgreSQL failover, durable multi-node HA, in-flight run recovery, broker outage, signer recovery, released-image execution, or production operations.

## Rejected alternatives

- Keep readiness green while retries fail.
- Exit on the first dependency failure in production-like supervision.
- Let workloads connect directly to PostgreSQL or cache scan authority locally.
- Treat database loss as an empty successful scan or no-change observation.
