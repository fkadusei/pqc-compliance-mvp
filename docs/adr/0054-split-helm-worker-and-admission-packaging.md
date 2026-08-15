# ADR 0054: Split Helm worker and admission packaging

**Status:** Accepted

## Context

The worker's checked-in Kubernetes baseline and locally qualified Cosign v3 admission policy were fixed manifests. Large organizations need repeatable packaging for managed Kubernetes, customer-cloud, on-premises, and OpenShift environments, but the workload and cluster-wide admission policy belong to different administrative trust boundaries. Combining them would either grant a worker operator unnecessary cluster authority or make ordinary workload upgrades depend on a cluster-security release. A chart that exposes every security control as a value could also turn safe defaults into an unsupported bypass surface.

OpenShift commonly assigns namespace-specific user and group IDs through its restricted security-context policy. Hard-coding the Kubernetes UID/GID baseline can conflict with that model, while requesting `anyuid` or installing a custom SecurityContextConstraint would unnecessarily expand privilege.

## Decision

Maintain two independent, strictly validated Helm charts:

1. `pqcscan-worker` owns only namespaced worker resources. It preserves the reviewed immutable image, one-replica durable-outbox model, required RuntimeClass, restricted namespace labels, non-root/seccomp/read-only/capability controls, external configuration and registry authority, encrypted storage requirement, and default-deny network policy. Security-critical settings are fixed rather than values.
2. `pqcscan-worker-admission` owns only the cluster-scoped `ClusterImagePolicy`. Its release repository, GitHub OIDC issuer, exact workflow/tag identity, Fulcio/Rekor endpoints, bundle format, and predicate are fixed and cannot be changed through values.

The policy-controller is not bundled until a complete immutable distribution, RBAC/webhook review, high-availability model, upgrade/recovery process, registry compatibility, and online/offline trust profile are qualified.

The `openshift` worker profile delegates numeric `runAsUser`, `runAsGroup`, and `fsGroup` allocation to the platform while retaining `runAsNonRoot` and all other portable controls. It installs no custom SCC and grants no SCC role. This is an OpenShift-compatible render profile, not evidence of live-platform qualification.

Helm itself is installed for development and CI at an exact version from its official HTTPS distribution with a per-platform pinned SHA-256 archive checksum. CI lints and renders both profiles, exercises strict schemas, and tests required and forbidden controls.

## Consequences

- Workload and cluster-security administrators can review and release their respective packages independently.
- Unknown values, mutable tags, alternate image repositories, placeholder digests, missing runtime/storage authority, and attempts to parameterize the release-signing authority fail closed.
- Organizations may pre-create the namespace, but then own the equivalent restricted and signature-admission labels.
- Provider, DNS, KMS, certificate, identity, and metadata egress remain separate site-specific overlays because portable Kubernetes NetworkPolicy cannot express all required FQDN and TLS-identity controls.
- A successful Helm render or lint does not prove RuntimeClass, SCC, CNI, storage encryption, signature-controller availability, provider egress, upgrade, recovery, or air-gapped behavior. Those require live qualification on each supported platform profile.

## Alternatives rejected

- **One chart with optional cluster resources:** couples different privilege domains and makes least-privilege delegation difficult.
- **Bundle policy-controller immediately:** would present a mixed or incompletely reviewed upstream distribution as production-ready.
- **Expose all pod and admission controls as values:** creates a broad misconfiguration and downgrade surface.
- **Request OpenShift `anyuid` or create a custom SCC:** expands privilege when the restricted platform-assigned identity is sufficient.
- **Replace the fixed Kustomize baseline immediately:** removes an independent, simple source-of-truth comparison before Helm profiles complete live qualification.
