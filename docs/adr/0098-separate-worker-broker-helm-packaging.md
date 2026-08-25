# ADR 0098: Separate worker credential-broker Helm packaging

## Status

Accepted as built and locally render/provenance-admission qualified. Protected `v0.40.0` supplied the matching command-capable release; independent verification and pair admission passed. Chart 0.3.1 pins worker digest `sha256:8eb06113d45159034d290f4dcbd4e4c99f8a133d58b6435fd2fdb21eed96147b` and broker digest `sha256:3d2461f620d9f5cbd47877970eda640cc6864fc07747df5d02a1c35eac37afa2` in separate Deployments and ServiceAccounts, connects only worker-to-broker mTLS through an internal ClusterIP Service, requires three distinct CSI identity provider classes, retains encrypted worker outbox authority, and applies default-deny plus selector/port-bound internal networking. No application workload, cloud IAM binding, managed signing key, GitHub/KMS egress, certificate issuer, provider class or production platform is qualified by rendering/admission.

## Context

ADR 0096 created the broker's independent signed OCI artifact. ADR 0097 rejected same-Pod packaging and added no-fallback executable mTLS commands. The existing `pqcscan-worker` chart still rendered only the worker, used an empty identity placeholder and had no broker Deployment, Service, certificate handoff or distinct network authority.

Placing the broker beside the worker as a sidecar would collapse Pod-scoped network and ordinary cloud workload identity. Giving both processes one ServiceAccount, one certificate provider class, one configuration record or one unrestricted egress policy would recreate the same authority collapse with different YAML.

## Decision

Advance `pqcscan-worker` as a strict pair package while retaining two independent workloads and refusing to select incompatible release artifacts; chart 0.3.1 is the first exact-digest release:

- one single-replica worker Deployment with one mandatory matching-release digest, encrypted retained outbox PVC, memory-backed source workspace, restricted runtime and one runner-client CSI identity;
- one two-replica worker credential-broker Deployment with the corresponding mandatory matching-release digest, rolling update, topology spread, one-disruption budget, TCP process probes, no outbox/workspace access and independent client/server CSI identities;
- two distinct token-free ServiceAccounts. The chart creates no cloud-IAM annotation or credential; a provider-specific external binding must target the exact role ServiceAccount;
- one ClusterIP-only broker Service on TCP 8445. There is no public, NodePort, LoadBalancer, Ingress or worker Service;
- three pairwise-distinct operator-created Secrets Store CSI provider classes for runner client, broker control-plane client and broker server certificate purposes. The chart creates no Kubernetes Secret, issuer, certificate or key body;
- one distinct public ConfigMap handoff for the exact runner enrollment registry and optional public CRL. It cannot be the worker or broker configuration ConfigMap;
- one shared image-pull Secret used only by kubelet and never mounted into either application container;
- a default-deny policy selecting only the pair, separate worker and broker control-plane egress, exact worker-to-broker egress and broker-from-worker ingress, and platform-DNS-only TCP/UDP 53;
- no default GitHub, KMS, metadata or public IP egress. The rendered pair is intentionally unable to perform managed acquisition/signing until a separately reviewed site overlay supplies destination-authenticated provider policy and distinct workload IAM; and
- standard Kubernetes numeric non-root identity and OpenShift-compatible platform-assigned numeric identity without `anyuid`, custom SCC or weakened application mTLS.

Chart 0.3.1 declares `appVersion` 0.40.0 and pins both independently verified digests. The values schema fixes both image repositories to their release roles, requires immutable nonzero lowercase SHA-256 digests, requires broker replicas between two and ten, fixes the internal service port, bounds names, rejects unknown fields and prevents role-confused repository substitution. Template validation rejects shared identity provider classes or shared configuration/public-trust maps. Tests render both the pinned defaults and explicit non-release substitution digests while separately rejecting placeholders and role swaps.

Helm does not generate worker or broker JSON because those files contain governed organization, SPIFFE, endpoint, provider and immutable key references. The operator must supply worker schema 2.0.0 and broker schema 5.0.0 whose DNS, paths, identities and port match the rendered package.

## Failure behavior

- Missing or placeholder digests, wrong repositories, mutable tags, unknown values, fewer than two broker replicas, wrong port, shared identity/config authority or fixed numeric identity in the OpenShift profile fail rendering or tests.
- Missing ConfigMaps, provider classes, RuntimeClass, encrypted StorageClass, image-pull credential, identity material or public enrollment state prevents scheduling or application readiness.
- Missing provider/KMS egress or cloud IAM causes closed dependency failure; it cannot broaden the NetworkPolicy or select development custody.
- Broker loss leaves the worker unable to obtain or confirm cleanup; it does not fall back to Unix, bearer, plaintext or direct App authority.
- NetworkPolicy and signature admission remain platform controls requiring live CNI/controller qualification; a rendered manifest is not enforcement evidence.

## Consequences

- A compromised scanner Pod does not automatically receive the broker ServiceAccount, server identity, App-signing workload role, public listener or provider network policy.
- Provider-neutral packaging works for managed, BYOC and on-premises profiles while provider-specific IAM and egress remain explicit overlays.
- The broker can survive one voluntary disruption, but TCP probes prove only listener availability, not control-plane/provider health or successful mTLS authorization.
- OpenShift rendering preserves application-layer mTLS while delegating numeric UID/GID to the platform.
- The next slice can execute the exact pinned pair against approved local identities and controlled denial endpoints before any live managed-provider qualification.

## Rejected alternatives

- Worker and broker containers in one Pod.
- One ServiceAccount, cloud role, certificate provider class or configuration file for both roles.
- A public broker Service, Ingress, NodePort or LoadBalancer.
- Default `0.0.0.0/0`, GitHub, KMS, metadata or arbitrary DNS egress.
- Helm-generated private keys, Kubernetes Secrets, provider credentials or tenant configuration.
- Marking Helm lint/render, TCP probes or image admission as released application execution or production qualification.
