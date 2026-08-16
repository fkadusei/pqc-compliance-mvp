# ADR 0062: Authenticated scheduled-discovery controller

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

ADR 0061 added deterministic scheduled visibility and an administrator-triggered evaluation route. Administrators should configure schedules and explicit retirement, but a production process must perform time-based reconciliation without borrowing user authority. The process must remain portable across managed, customer-cloud, on-premises, and disconnected deployments, tolerate multiple replicas, and avoid acquiring scan, provider, policy, retirement, or database authority.

Reconciliation is one short serializable PostgreSQL transaction. It selects one due organization asset, locks the governed asset, reloads and verifies immutable inputs, appends at most one event, and commits. A long-lived job lease would duplicate transaction coordination, add recovery state, and create a new persistence model without protecting external work.

## Decision

Add a separate `pqcscan-controller` executable and `discovery-controller` workload principal. One principal is bound to one organization by static evaluation authentication or by the strict SPIFFE path `spiffe://{trust-domain}/organizations/{organization}/discovery-controllers/{controller}`. It can call only `POST /v1/controller/discovery/lifecycle/reconcile`. The control plane derives organization and server time from authenticated state; the request body is exactly `{}`.

The workload route returns one verified lifecycle record or `204` when no transition is due. The existing administrator route remains available for controlled evaluation and troubleshooting, but controller credentials cannot configure schedules, dispatch scans, retire assets, administer assets, or use runner/broker routes. The controller never connects to PostgreSQL, accepts target/provider content, or produces policy posture.

The executable performs one request at a time with bounded polling, request timeouts, capped exponential backoff and jitter, a consecutive-failure exit gate, and bounded graceful shutdown. It emits only closed lifecycle codes, visibility state, counters, and delays. Tenant, asset, owner, repository, credential, provider body, signature, raw error, and local path values are absent from logs and metrics.

High availability uses the already qualified serializable reconciliation transaction and append-only uniqueness. Multiple replicas may race safely; one commits a transition and the others observe no due work or retry a serialization conflict through the storage boundary. Durable leases remain reserved for long-running scan/collector work that crosses external boundaries.

Evaluation may use a private rotating bearer file on explicit loopback HTTP. Production uses TLS 1.3 mTLS with exact certificate fingerprint enrollment, SPIFFE-derived tenant/role, hot-reloaded certificate/trust material, HTTPS only, and no bearer fallback. This decision adds no migration and no infrastructure dependency.

## Consequences

- Schedule and retirement authority remain with administrators; elapsed time execution is delegated narrowly to an organization controller.
- Controller replicas remain safe without a second scheduler database or distributed lock service.
- One organization-bound controller is the first bounded slice. A future hosted fleet coordinator requires a separate cross-tenant authority decision rather than silently broadening this identity.
- The command and cloud-free contracts are built and testable locally. Production qualification still requires approved issuer/enrollment, immutable workload audit, authenticated telemetry, signed packaging, controller HA/upgrade/recovery exercises, and site-specific deployment approval.

## Rejected alternatives

- Reuse an organization-administrator token for autonomous scheduling.
- Give the controller direct PostgreSQL credentials or cross-tenant list authority.
- Add a durable lease for a short transaction that performs no external work.
- Let schedules, provider events, or controller configuration choose tenant, target, policy, scan credentials, or retirement.
- Log raw API errors or tenant/asset identifiers as operational labels.
