# Local workload-identity CSI foundation

PQCScan discovery workloads reference `secrets-store.csi.k8s.io` volumes but do not install a cluster driver or provider. For the controlled Docker Desktop qualification environment, install the pinned Kubernetes SIGs Secrets Store CSI Driver with:

```bash
make install-local-csi
make test-local-csi-live
```

The installer refuses every Kubernetes context except `docker-desktop`, verifies the chart `1.6.0` SHA-256 digest, uses atomic Helm rollback, disables Windows, Kubernetes Secret synchronization, provider health checks, and service-account token requests, and enables only 30-second mounted-file rotation. The driver is privileged node infrastructure and must not be installed or modified by ordinary tenant users.

This installs only the CSI core. It does not create a `SecretProviderClass`, issuer, provider, certificate, private key, Kubernetes Secret, PQCScan workload, or production trust. A separately reviewed provider/issuer must generate or retrieve exact role-specific identities and mount them as read-only files. Production profiles pin and independently qualify their own driver, provider, issuer, node/runtime, RBAC, audit, rotation, revocation, recovery, and upgrade controls.

Uninstalling the local driver is an explicit operator action:

```bash
env \
  HELM_CONFIG_HOME="$PWD/.cache/helm/config" \
  HELM_CACHE_HOME="$PWD/.cache/helm/cache" \
  HELM_DATA_HOME="$PWD/.cache/helm/data" \
  .cache/tools/helm-v3.21.4/darwin-arm64/helm uninstall csi-secrets-store --namespace kube-system
```

Do not run the uninstall command while Pods still mount Secrets Store CSI volumes.

## Node-generated workload certificate provider

The selected certificate direction uses cert-manager CSI so each leaf private key is generated in node memory and mounted directly into one Pod. Install and verify the provider-only foundation with:

```bash
make install-local-cert-manager-csi
make test-local-cert-manager-csi-live
```

The installer pins cert-manager `v1.20.3` and cert-manager CSI driver `v0.16.0` archives, refuses contexts other than `docker-desktop`, registers the driver on every local node, disables automatic CertificateRequest approval, and enables CSI token requests so a future request is authenticated as the mounting Pod ServiceAccount. It installs no issuer or identity material and intentionally creates no Kubernetes Secret, Issuer, ClusterIssuer, Certificate, or CertificateRequest.

The discovery chart now includes a closed `certManagerCSI` mode with separate controller and collector create/use RBAC and exact approval policies for issuer, namespace, authenticated ServiceAccount, role URI, client-auth usage, ECDSA P-384 and one hour. The pinned approver and a digest-pinned external Vault development signer are locally qualified separately: the signer drill proves two fresh public issuances, chain/URI validation, public CRL revocation, outage closure and no Kubernetes Secret. Run it with `make test-local-vault-pki-live`. This still does not qualify the chart's real CSI mount, exact application enrollment, automatic renewal, application revocation handling, signer recovery, production Vault custody, OpenShift, or production deployment.
