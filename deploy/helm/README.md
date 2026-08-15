# PQCScan Helm packaging foundation

This directory contains two deliberately separate Helm charts:

- `pqcscan-worker` installs the namespaced worker workload, service account, durable outbox claim, and fail-closed network policy.
- `pqcscan-worker-admission` installs the cluster-scoped signature policy for the worker release identity.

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

The charts do not create credentials, private keys, broad provider egress, custom SecurityContextConstraints, cluster roles, a policy controller, or a control plane. Provider, DNS, KMS, certificate, identity, and metadata egress must be added through separately reviewed site-specific policy.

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

The default image is the independently verified `v0.25.0` multi-architecture digest. Changing the repository is forbidden by schema; changing the digest requires a lowercase immutable SHA-256 digest and remains subject to admission verification.

## OpenShift scope and limitations

The OpenShift values profile removes fixed `runAsUser`, `runAsGroup`, and `fsGroup` fields while retaining `runAsNonRoot`, RuntimeDefault seccomp, dropped capabilities, read-only root, resource limits, RuntimeClass, and network/storage gates. This lets an approved restricted-v2 SCC allocate the namespace identity rather than asking for `anyuid`.

Successful rendering is not OpenShift qualification. A real supported OpenShift cluster must still prove SCC assignment, RuntimeClass behavior, PVC ownership, CNI default-deny enforcement, route and DNS behavior, signature admission, upgrades, failure recovery, and negative egress cases. The chart intentionally creates no custom SCC and grants no SCC role.

## Production status

This is a production-oriented packaging foundation, not a production-readiness claim. Remaining gates include a fully immutable policy-controller distribution, high availability and recovery drills, Kubernetes and OpenShift live qualification, exact provider/DNS/KMS egress overlays, air-gapped registry and Sigstore trust, release rollback/upgrade tests, and independent production approval.
