# PQCScan Helm packaging foundation

This directory contains three deliberately separate Helm charts:

- `pqcscan-worker` installs the namespaced worker workload, service account, durable outbox claim, and fail-closed network policy.
- `pqcscan-worker-admission` installs cluster-scoped, role-specific signature policies for worker, worker credential-broker, controller, collector, and collector-broker release identities. The worker credential-broker policy is bound to `pqcscan-credential-broker`, its dedicated release workflow, and the shared read-only worker registry credential. This is admission authority only; the worker chart does not yet package the broker sidecar or its socket/identity/egress boundary.
- `pqcscan-discovery-workloads` installs separate multi-replica collector and scheduled-discovery controller Deployments, identities, disruption budgets, and fail-closed network policies.

The split is an administrative and security boundary. A workload administrator can manage the worker without receiving authority to change cluster-wide admission policy. A cluster security administrator can review and install the admission policy independently. The Sigstore policy-controller itself is not bundled: its images, RBAC, webhook availability, upgrades, recovery, registry behavior, and trust roots require a separately qualified production distribution.

## Validate locally

The project downloads a pinned Helm release and verifies its official archive checksum before use:

```bash
make install-helm
make test-helm-package
make test-deployment-policy
```

The tests lint both charts, render standard Kubernetes and OpenShift profiles, reject mutable or placeholder images and unknown values, and verify the security invariants in the rendered resources.

## Required operator-supplied dependencies

Before installation, the target environment must provide:

- an existing `pqcscan-worker-config` ConfigMap containing reviewed worker configuration;
- exactly one private-registry pull Secret named `pqcscan-worker-registry`;
- an approved `pqcscan-sandbox` RuntimeClass that supplies process, syscall, and no-execute workspace isolation;
- an encrypted `pqcscan-encrypted` StorageClass for the durable outbox;
- a labelled control-plane namespace and `pqcscan-api` pods reachable only on TCP 8443;
- a separately installed and production-qualified Sigstore policy-controller before the admission chart is installed.
- approved immutable controller, collector, and collector-broker image digests, reviewed ConfigMaps, and separate CSI identities that deliver exact mTLS files without embedding key bodies in Helm values;
- a separately governed collector credential broker plus site-specific destination-authenticated GitHub/DNS egress. The default discovery policy does not permit public-provider egress.

The charts do not create credentials, private keys, broad provider egress, custom SecurityContextConstraints, cluster roles, a policy controller, or a control plane. Provider, DNS, KMS, certificate, identity, and metadata egress must be added through separately reviewed site-specific policy.

The discovery chart intentionally has no default image digests and refuses to render until all three role digests are supplied. It fixes each repository to its role, uses two replicas and one-disruption budgets, and keeps the controller, collector, and broker on separate service accounts and certificate-provider references. The broker mounts independent server-only and client-only identities and exposes only an internal collector-facing mTLS Service; provider egress remains denied. Separate enforce-mode admission policies bind controller, collector, and broker to exact digest-form repository globs; the collector prefix cannot match the broker. The fixed `pqcscan-discovery-registry` Secret is used as an image pull secret and never mounted. Multiple controller replicas rely on the existing serializable reconciliation transaction, not a second leader-election authority. Rendering proves package structure only; it does not prove broker image publication/admission, issuance, CNI behavior, provider access, failover, or recovery.

## Render or install

Render the standard Kubernetes profile:

```bash
.cache/tools/helm-v3.21.4/$(go env GOOS)-$(go env GOARCH)/helm template \
  pqcscan deploy/helm/pqcscan-worker \
  --namespace pqcscan-worker
```

Render the OpenShift-compatible profile:

```bash
.cache/tools/helm-v3.21.4/$(go env GOOS)-$(go env GOARCH)/helm template \
  pqcscan deploy/helm/pqcscan-worker \
  --namespace pqcscan-worker \
  -f deploy/helm/pqcscan-worker/values-openshift.yaml
```

The default chart creates and retains the namespace so its restricted Pod Security and signature-policy opt-in labels are explicit. If an administrator pre-creates and governs the namespace, set `namespace.create=false` only after applying equivalent labels. Do not combine the default with `helm install --create-namespace`, because Helm cannot label a namespace created by that flag before admission.

Install the worker after all prerequisites exist:

```bash
helm upgrade --install pqcscan deploy/helm/pqcscan-worker \
  --namespace pqcscan-worker
```

Render discovery workloads with reviewed image digests:

```bash
helm template pqcscan-discovery deploy/helm/pqcscan-discovery-workloads \
  --namespace pqcscan-discovery \
  --set-string controller.image.digest=sha256:<verified-controller-digest> \
  --set-string collector.image.digest=sha256:<verified-collector-digest>
```

The default discovery identity mode remains the opaque Secrets Store CSI handoff. To render the closed node-generated certificate mode, provide an operator-created external issuer and exact organization identity:

```bash
helm template pqcscan-discovery deploy/helm/pqcscan-discovery-workloads \
  --namespace pqcscan-discovery \
  --set-string controller.image.digest=sha256:<verified-controller-digest> \
  --set-string collector.image.digest=sha256:<verified-collector-digest> \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.organizationID=<organization-id>
```

This mode creates role-specific request and approval RBAC but no issuer, trust bundle, Certificate, Secret, or key body. It requires cert-manager with automatic approval disabled, cert-manager CSI token requests, and approver-policy. It deliberately refuses the OpenShift profile until file ownership and SCC behavior are independently qualified.

The default worker image is the independently verified and locally admitted `v0.39.0` multi-architecture digest. Changing the repository is forbidden by schema; changing the digest requires a lowercase immutable SHA-256 digest and remains subject to admission verification. The worker credential-broker digest is separately verified/admitted but is not a workload value until the secure co-location contract is implemented.

## OpenShift scope and limitations

The OpenShift values profile removes fixed `runAsUser`, `runAsGroup`, and `fsGroup` fields while retaining `runAsNonRoot`, RuntimeDefault seccomp, dropped capabilities, read-only root, resource limits, RuntimeClass, and network/storage gates. This lets an approved restricted-v2 SCC allocate the namespace identity rather than asking for `anyuid`.

Successful rendering is not OpenShift qualification. A real supported OpenShift cluster must still prove SCC assignment, RuntimeClass behavior, PVC ownership, CNI default-deny enforcement, route and DNS behavior, signature admission, upgrades, failure recovery, and negative egress cases. The chart intentionally creates no custom SCC and grants no SCC role.

## Production status

This is a production-oriented packaging foundation, not a production-readiness claim. Remaining gates include a fully immutable policy-controller distribution, high availability and recovery drills, Kubernetes and OpenShift live qualification, exact provider/DNS/KMS egress overlays, air-gapped registry and Sigstore trust, release rollback/upgrade tests, and independent production approval.
