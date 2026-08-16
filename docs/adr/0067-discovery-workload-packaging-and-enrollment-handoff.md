# ADR 0067: Discovery workload packaging and enrollment handoff

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

The repository collector and scheduled-discovery controller have separate authenticated roles and cloud-free executable paths, but neither role had a minimal container image or deployable Kubernetes package. The collector also lacked liveness/readiness endpoints. Production enrollment must not place certificate or private-key bodies in Helm values, ConfigMaps, image layers, logs, or application persistence. Multiple controller replicas must not introduce a second authority or coordination database when the existing serializable reconciliation transaction already guarantees one immutable transition.

## Decision

Add separate minimal, non-root controller and collector images. Each image contains only its own executable and shared library code. Add one strict `pqcscan-discovery-workloads` Helm chart that creates separate service accounts, multi-replica Deployments, disruption budgets, topology spread, resource bounds, restricted pod controls, default-deny networking, and independent configuration and workload-identity mounts.

The chart accepts only opaque `SecretProviderClass` names for certificate enrollment handoff through the Secrets Store CSI volume contract. It does not create or receive certificate/key bodies, Kubernetes Secret objects, issuer credentials, or provider-specific enrollment resources. The executable still verifies the exact mTLS chain, fingerprint, SPIFFE role, tenant, trust domain, and server identity. Missing, stale, malformed, or role-confused enrollment material fails closed. Kubernetes service-account tokens remain disabled and are not authentication authority.

Both workloads default to two replicas. Controller concurrency continues to rely on the PostgreSQL serializable append-only transaction described by ADR 0062; no leader-election token, cluster RBAC, or new persistence dependency is added. Collector replicas obtain distinct server-selected five-minute run authorities and cannot select target or tenant. Separate disruption budgets preserve one replica during voluntary disruption, but chart rendering alone does not qualify failover.

The chart fixes controller and collector image repositories by role and refuses to render without independently approved immutable SHA-256 digests. The default network policy permits only the labelled mTLS control plane for both roles and the labelled credential broker for the collector. Public provider and DNS egress remain denied until a reviewed site-specific CNI/firewall/egress-gateway policy is installed. The chart does not bundle the control plane, broker, issuer, CSI driver/provider, RuntimeClass, image credentials, signature admission policy, or telemetry backend.

## Consequences

- Workload packaging, enrollment handoff, probes, and HA-shaped manifests are built and locally render-qualified without cloud resources or secret material.
- Controller and collector identities, images, configuration, and service accounts remain non-interchangeable.
- The collector health endpoint is identifier-free and exits with the workload when the supervised collector fails.
- Production qualification still requires signed published images, approved issuer/CSI integration, broker peer identity, authenticated telemetry, real multi-replica upgrade/failure/database-recovery drills, exact provider egress, and independent platform approval.

## Rejected alternatives

- Store certificate or private-key bodies in Helm values, ConfigMaps, or checked-in Kubernetes Secrets.
- Reuse one image, service account, SPIFFE identity, or configuration for both roles.
- Give either workload Kubernetes API access or controller leader-election RBAC.
- Add Redis, Kubernetes Leases, or another scheduler database for short controller transactions.
- Permit unrestricted internet or DNS egress so the collector works without site review.
- Treat successful Helm rendering as live HA or production qualification.
