# Kubernetes and OpenShift production qualification

## Status and scope

This is an executable future runbook. Existing Docker Desktop, rendered-chart, server-side dry-run and local admission results are prerequisites only. This runbook qualifies one exact Kubernetes or OpenShift platform profile, released image set, workload identity implementation, network/storage policy and availability/recovery design.

Follow the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and use the [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Platform matrix

Qualify each supported combination separately:

- distribution and version;
- managed or self-managed control plane;
- architecture and node OS;
- container runtime and RuntimeClass;
- CNI and network-policy implementation;
- CSI drivers and approved certificate/secret providers;
- admission controller and signature-verification policy;
- ingress/service mesh, DNS and egress controls;
- storage classes, zones and topology; and
- OpenShift SCC/SELinux profile where applicable.

## Prerequisites

- A production-representative non-production cluster with at least the intended failure-domain count.
- Immutable released controller, collector and broker image digests with verified signatures, SBOMs and provenance.
- Reviewed Helm values and rendered manifests; approved service accounts, RBAC, namespaces, quotas, PDBs and topology spread.
- Approved external workload issuer and trust distribution. No Kubernetes Secret may contain a workload private key.
- Approved PostgreSQL, Vault/provider and GitHub test integrations, or explicit bounded substitutes for platform-only phases.
- Audit, metrics, logs and events retained in an approved system without secrets or private scan evidence.

## Qualification procedure

1. Record cluster/distribution versions, node pools, zones, CNI/CSI/admission versions, immutable image/chart/policy digests and effective security settings.
2. Run repository gates:

   ```bash
   make test-platform-builds
   make test-deployment-policy
   make test-helm-package
   make test-release-policy
   make test-workload-identity
   make test-certificate-lifecycle
   ```

3. Verify every image signature, source/workflow/ref/role claim and exact digest before deployment. Deny tag-only, unrelated, unavailable and role-swapped images.
4. Deploy at least two replicas for applicable services. Confirm non-root execution, read-only filesystem, dropped capabilities, seccomp, no privilege escalation, bounded resources, separate service accounts, default-deny networking and exact egress.
5. Exercise normal authenticated discovery traffic and one exact repository acquisition. Confirm role-separated mTLS, readiness/liveness behavior, tenant binding and no direct database/provider authority from unauthorized workloads.
6. Confirm workload certificate fresh-key renewal and enrollment overlap/removal for all client leaves and the broker server leaf. Revoke one exact client and verify application-visible denial.

## Mandatory denial tests

- unsigned, incorrectly signed, mutable, unrelated-repository, wrong-role and unavailable images;
- privileged pod, host namespace/path, added capability, writable root, unexpected UID/SCC, token automount and unauthorized service account;
- cross-namespace or cross-role RBAC, issuer-use and SPIFFE substitution;
- network access outside exact API, broker, DNS, provider and telemetry destinations;
- missing/untrusted/expired/revoked certificate, wrong EKU/SAN/server name and stale enrollment;
- unavailable CSI mount, non-atomic credential projection and Kubernetes Secret synchronization;
- malformed/unknown Helm values and unsupported distribution/profile combinations.

## Availability, upgrade and recovery

- Drain and replace nodes one at a time; prove PDB/topology behavior and continued service through a surviving replica.
- Terminate/restart each controller, collector, broker and API replica during idle and in-flight work.
- Interrupt CNI, DNS, CSI, issuer, Vault/provider and database connectivity independently; confirm readiness closes, authority does not broaden and bounded recovery occurs.
- Exercise rolling upgrade and rollback for images, charts, CRDs, CNI/CSI/admission dependencies and platform minor versions.
- Demonstrate cluster/namespace restoration, PostgreSQL recovery linkage and re-establishment of workload trust without reusing private keys.
- Measure sustained and burst load, queue/backpressure, CPU/memory/storage, quotas, autoscaling behavior and telemetry cardinality.

## OpenShift-specific evidence

- Exact SCC assignment and denial of `anyuid` unless a separately approved design requires it.
- SELinux labels, restricted-v2 behavior, Route/egress/network policy, Operator/OLM ownership and upgrade path.
- Numeric identity selected by the platform while filesystem access and CSI mounts remain least privilege.

## Pass criteria

Qualification passes only for the exact recorded matrix when normal traffic, all denial cases, workload rotation/revocation, node/replica recovery, dependency failure, rolling upgrade/rollback and capacity objectives pass. Critical/high platform findings, skipped mandatory cases, mutable artifacts, secret/private-key leakage or unreviewed privileges are stop conditions.
