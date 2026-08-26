# PQCScan Helm packaging foundation

This directory contains three deliberately separate Helm charts:

- `pqcscan-worker` installs the worker and worker credential broker as separate Deployments and ServiceAccounts, a broker-only internal Service, three distinct CSI identity handoffs, a durable worker outbox claim, broker disruption budget, and fail-closed per-workload network policy. They are never sidecars.
- `pqcscan-worker-admission` installs cluster-scoped, role-specific signature policies for worker, worker credential-broker, controller, collector, and collector-broker release identities. The worker credential-broker policy is bound to `pqcscan-credential-broker`, its dedicated release workflow, and the shared read-only worker registry credential. This remains admission authority only.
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

- an existing `pqcscan-worker-config` ConfigMap containing reviewed worker configuration under the exact `worker.json` key;
- an existing `pqcscan-worker-credential-broker-config` ConfigMap containing reviewed broker schema 5.0.0 configuration under the exact `credential-broker.json` key;
- an existing `pqcscan-worker-credential-broker-public-trust` ConfigMap containing the exact public runner enrollment registry under `workload-identities.json`. When broker configuration selects CRL enforcement, the same ConfigMap must also contain the reviewed public `client-ca.crl.pem` key;
- exactly one private-registry pull Secret named `pqcscan-worker-registry`;
- for the default `secretsStore` identity mode, three distinct, operator-created Secrets Store CSI provider classes named `pqcscan-worker-client-identity`, `pqcscan-worker-broker-client-identity`, and `pqcscan-worker-broker-server-identity`; they must project the reviewed runner-client, broker-control-plane-client, and broker-server files without creating Kubernetes Secrets;
- an approved `pqcscan-sandbox` RuntimeClass that supplies process, syscall, and no-execute workspace isolation;
- an encrypted `pqcscan-encrypted` StorageClass for the durable outbox;
- a labelled control-plane namespace and `pqcscan-api` pods reachable only on TCP 8443;
- a separately installed and production-qualified Sigstore policy-controller before the admission chart is installed.
- approved immutable controller, collector, and collector-broker image digests, reviewed ConfigMaps, and separate CSI identities that deliver exact mTLS files without embedding key bodies in Helm values;
- a separately governed collector credential broker plus site-specific destination-authenticated GitHub/DNS egress. The default discovery policy does not permit public-provider egress.

For release name `pqcscan` in namespace `pqcscan-worker`, the internal broker DNS name is `pqcscan-pqcscan-credential-broker.pqcscan-worker.svc`. The worker schema-2 configuration must use that exact HTTPS origin, TLS server name, and reviewed broker-server SPIFFE ID. Broker schema 5.0.0 must listen on `0.0.0.0:8445` with explicit non-loopback approval and paths matching the separate client, server, and public-trust mounts. Helm does not generate or rewrite either configuration because tenant, SPIFFE, provider and key authority belong to authenticated operations.

The charts do not create credentials, private keys, cloud IAM bindings, broad provider egress, custom SecurityContextConstraints, cluster roles, a policy controller, or a control plane. DNS is limited to the platform DNS pods; worker-to-broker, broker ingress, and both control-plane paths are selector/port bound. GitHub, KMS, metadata and public-provider egress remain denied until separately reviewed site-specific policy is added.

The discovery chart intentionally has no default image digests and refuses to render until all three role digests are supplied. It fixes each repository to its role, uses two replicas and one-disruption budgets, and keeps the controller, collector, and broker on separate service accounts and certificate-provider references. The broker mounts independent server-only and client-only identities and exposes only an internal collector-facing mTLS Service; provider egress remains denied. Separate enforce-mode admission policies bind controller, collector, and broker to exact digest-form repository globs; the collector prefix cannot match the broker. The fixed `pqcscan-discovery-registry` Secret is used as an image pull secret and never mounted. Multiple controller replicas rely on the existing serializable reconciliation transaction, not a second leader-election authority. Rendering proves package structure only; it does not prove broker image publication/admission, issuance, CNI behavior, provider access, failover, or recovery.

## Render or install

Render the standard Kubernetes profile:

```bash
.cache/tools/helm-v3.21.4/$(go env GOOS)-$(go env GOARCH)/helm template \
  pqcscan deploy/helm/pqcscan-worker \
  --namespace pqcscan-worker \
  --set-string image.digest=sha256:<verified-command-capable-worker-digest> \
  --set-string broker.image.digest=sha256:<verified-command-capable-broker-digest>
```

Render the OpenShift-compatible profile:

```bash
.cache/tools/helm-v3.21.4/$(go env GOOS)-$(go env GOARCH)/helm template \
  pqcscan deploy/helm/pqcscan-worker \
  --namespace pqcscan-worker \
  --set-string image.digest=sha256:<verified-command-capable-worker-digest> \
  --set-string broker.image.digest=sha256:<verified-command-capable-broker-digest> \
  -f deploy/helm/pqcscan-worker/values-openshift.yaml
```

The default chart creates and retains the namespace so its restricted Pod Security and signature-policy opt-in labels are explicit. If an administrator pre-creates and governs the namespace, set `namespace.create=false` only after applying equivalent labels. Do not combine the default with `helm install --create-namespace`, because Helm cannot label a namespace created by that flag before admission.

Install the worker after all prerequisites exist:

```bash
helm upgrade --install pqcscan deploy/helm/pqcscan-worker \
  --namespace pqcscan-worker \
  --set-string image.digest=sha256:<verified-command-capable-worker-digest> \
  --set-string broker.image.digest=sha256:<verified-command-capable-broker-digest>
```

The default worker identity mode remains the opaque Secrets Store handoff. For a Kubernetes environment with an independently installed cert-manager CSI driver, approver-policy, and external client/server issuers, render the closed node-generated mode with authenticated organization and role subjects:

```bash
helm template pqcscan deploy/helm/pqcscan-worker \
  --namespace pqcscan-worker \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki-server \
  --set identity.certManager.organizationID=<organization-id>
```

This mode creates three exact request/approval policy bindings but no issuer, Certificate, Secret, trust bundle or key body. It refuses OpenShift until its SCC and CSI file-ownership behavior are independently qualified. Rendering does not qualify live issuance or application execution.

Render discovery workloads with reviewed image digests:

```bash
helm template pqcscan-discovery deploy/helm/pqcscan-discovery-workloads \
  --namespace pqcscan-discovery \
  --set-string controller.image.digest=sha256:<verified-controller-digest> \
  --set-string collector.image.digest=sha256:<verified-collector-digest> \
  --set-string broker.image.digest=sha256:<verified-collector-broker-digest>
```

The default discovery identity mode remains the opaque Secrets Store CSI handoff. To render the closed node-generated certificate mode, provide an operator-created external issuer and exact organization identity:

```bash
helm template pqcscan-discovery deploy/helm/pqcscan-discovery-workloads \
  --namespace pqcscan-discovery \
  --set-string controller.image.digest=sha256:<verified-controller-digest> \
  --set-string collector.image.digest=sha256:<verified-collector-digest> \
  --set-string broker.image.digest=sha256:<verified-collector-broker-digest> \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.organizationID=<organization-id>
```

This mode creates role-specific request and approval RBAC but no issuer, trust bundle, Certificate, Secret, or key body. It requires cert-manager with automatic approval disabled, cert-manager CSI token requests, and approver-policy. It deliberately refuses the OpenShift profile until file ownership and SCC behavior are independently qualified.

Protected `v0.41.0` and worker chart 0.5.1 pin independently verified worker digest `sha256:cf2ae750f496ddfdb7670e88d467844ec9768a3be4871c425f86e59232f40736` and broker digest `sha256:1b7b4bbaa42b47d8463cb60fc2aa0e07d174db9eda4f1ab07e6d4080eb88da3f`. The chart keeps each repository fixed to its role, uses the worker image itself for same-UID `init-runtime`, and mounts public enrollment/optional CRL as one updateable ConfigMap directory. Only exact contained Kubernetes atomic links or safe regular files are accepted. The chart does not add a third projector workload and does not claim that raw ConfigMap enrollment provides generation-bound bundle governance. See ADRs 0101 and 0102.

## Controlled exact-image local test

With Docker Desktop Kubernetes, the pinned cert-manager CSI and approver-policy installations, and a private one-host Docker config containing read-only GHCR pull authority:

```bash
PQC_RELEASE_TEST_DOCKER_CONFIG=/absolute/private/config.json \
  make test-local-released-worker-pair-live
```

The harness accepts a Docker config path, never a token argument. It creates one temporary kubelet-only pull Secret and deletes it. The exact v0.41 pair passed same-image runtime init, node-generated identity, mTLS role/tenant denial, no-remount enrollment/CRL update, lower-CRL rollback closure, restart/outage recovery, zero provider calls, secret canaries and cleanup. The test uses evaluation `runc`, standard hostpath storage, memory development keys and denial-only dependencies; it does not enable GitHub, KMS or provider egress and is not production qualification. See ADRs 0100 and 0102.

## OpenShift scope and limitations

The OpenShift values profile removes fixed `runAsUser`, `runAsGroup`, and `fsGroup` fields while retaining `runAsNonRoot`, RuntimeDefault seccomp, dropped capabilities, read-only root, resource limits, RuntimeClass, and network/storage gates. This lets an approved restricted-v2 SCC allocate the namespace identity rather than asking for `anyuid`.

Successful rendering is not OpenShift qualification. A real supported OpenShift cluster must still prove SCC assignment, RuntimeClass behavior, PVC ownership, CNI default-deny enforcement, route and DNS behavior, signature admission, upgrades, failure recovery, and negative egress cases. The chart intentionally creates no custom SCC and grants no SCC role.

## Production status

This is a production-oriented packaging foundation, not a production-readiness claim. Exact v0.41.0 image execution and no-remount trust behavior are locally qualified only under ADR 0102 evaluation controls. External cloud-IAM binding, managed result/App custody, exact provider egress/cleanup, production RuntimeClass/encrypted storage/CNI, Kubernetes and OpenShift HA/upgrade/recovery, air-gap trust and independent production approval remain separate work.
