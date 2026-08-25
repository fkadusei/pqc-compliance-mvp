#!/bin/sh
set -eu

version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_bin="${HELM_BIN:-.cache/tools/helm-${version}/${platform}/helm}"

if [ ! -x "$helm_bin" ]; then
  printf 'Helm is not installed at %s; run make install-helm\n' "$helm_bin" >&2
  exit 1
fi

worker_chart="deploy/helm/pqcscan-worker"
admission_chart="deploy/helm/pqcscan-worker-admission"
discovery_chart="deploy/helm/pqcscan-discovery-workloads"
test_digest="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT HUP INT TERM

worker_lint() {
  "$helm_bin" lint --strict "$worker_chart" \
    --set-string image.digest="$test_digest" \
    --set-string broker.image.digest="$test_digest" "$@"
}

worker_template() {
  "$helm_bin" template pqcscan "$worker_chart" --namespace pqcscan-worker \
    --set-string image.digest="$test_digest" \
    --set-string broker.image.digest="$test_digest" "$@"
}

worker_lint
worker_lint -f "$worker_chart/values-openshift.yaml"
"$helm_bin" template pqcscan "$worker_chart" --namespace pqcscan-worker > "$temporary/pinned-worker.yaml"
"$helm_bin" lint --strict "$admission_chart"
"$helm_bin" lint --strict "$discovery_chart" \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest"
"$helm_bin" lint --strict "$discovery_chart" -f "$discovery_chart/values-openshift.yaml" \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest"

worker_template > "$temporary/kubernetes.yaml"
worker_template -f "$worker_chart/values-openshift.yaml" > "$temporary/openshift.yaml"
worker_template --set broker.publicTrust.clientCRL.enabled=true > "$temporary/worker-crl.yaml"
worker_template \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki-server \
  --set identity.certManager.organizationID=example-org > "$temporary/worker-cert-manager.yaml"
"$helm_bin" template pqcscan "$worker_chart" --namespace pqcscan-worker-second \
  --set-string image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki-server \
  --set identity.certManager.organizationID=example-org > "$temporary/worker-cert-manager-second.yaml"
"$helm_bin" template pqcscan-admission "$admission_chart" --namespace cosign-system > "$temporary/admission.yaml"
"$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" > "$temporary/discovery.yaml"
"$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery \
  -f "$discovery_chart/values-openshift.yaml" \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" > "$temporary/discovery-openshift.yaml"
"$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki-server \
  --set identity.certManager.organizationID=example-org > "$temporary/discovery-cert-manager.yaml"

require_text() {
  file="$1"
  value="$2"
  if ! grep -F -- "$value" "$file" >/dev/null; then
    printf 'rendered contract is missing %s in %s\n' "$value" "$file" >&2
    exit 1
  fi
}

require_text "$temporary/pinned-worker.yaml" 'ghcr.io/fkadusei/pqcscan-worker@sha256:8eb06113d45159034d290f4dcbd4e4c99f8a133d58b6435fd2fdb21eed96147b'
require_text "$temporary/pinned-worker.yaml" 'ghcr.io/fkadusei/pqcscan-credential-broker@sha256:3d2461f620d9f5cbd47877970eda640cc6864fc07747df5d02a1c35eac37afa2'

for value in \
  'policy.sigstore.dev/include: "true"' \
  'pod-security.kubernetes.io/enforce: restricted' \
  'automountServiceAccountToken: false' \
  'runtimeClassName: "pqcscan-sandbox"' \
  'runAsNonRoot: true' \
  'runAsUser: 65532' \
  'seccompProfile:' \
  'allowPrivilegeEscalation: false' \
  'readOnlyRootFilesystem: true' \
  'drop:' \
  'ghcr.io/fkadusei/pqcscan-worker@sha256:aaaaaaaa' \
  'ghcr.io/fkadusei/pqcscan-credential-broker@sha256:aaaaaaaa' \
  'pqcscan.io/workload-role: worker' \
  'pqcscan.io/workload-role: credential-broker' \
  'kind: PodDisruptionBudget' \
  'minAvailable: 1' \
  'type: ClusterIP' \
  'targetPort: mtls' \
  'port: 8445' \
  'secretProviderClass: "pqcscan-worker-client-identity"' \
  'secretProviderClass: "pqcscan-worker-broker-client-identity"' \
  'secretProviderClass: "pqcscan-worker-broker-server-identity"' \
  'mountPath: /etc/pqcscan/worker.json' \
  'subPath: worker.json' \
  'mountPath: /etc/pqcscan/credential-broker.json' \
  'subPath: credential-broker.json' \
  'mountPath: /run/pqcscan-public/workload-identities.json' \
  'subPath: "workload-identities.json"' \
  'kubernetes.io/metadata.name: kube-system' \
  'k8s-app: kube-dns' \
  'storageClassName: "pqcscan-encrypted"' \
  'pqcscan.io/control-plane: "true"' \
  'port: 8443'
do
  require_text "$temporary/kubernetes.yaml" "$value"
done

require_text "$temporary/worker-crl.yaml" 'mountPath: /run/pqcscan-public/client-ca.crl.pem'
require_text "$temporary/worker-crl.yaml" 'subPath: "client-ca.crl.pem"'
if grep -F -- 'mountPath: /run/pqcscan-public/client-ca.crl.pem' "$temporary/kubernetes.yaml" >/dev/null; then
  printf 'worker chart mounted an unconfigured public client CRL\n' >&2
  exit 1
fi

for forbidden in 'privileged: true' 'hostNetwork: true' 'hostPID: true' 'hostIPC: true' 'hostPath:' ':latest' '0.0.0.0/0' '::/0' 'namespaceSelector: {}' 'podSelector: {}'; do
  if grep -F -- "$forbidden" "$temporary/kubernetes.yaml" >/dev/null; then
    printf 'rendered Kubernetes profile contains forbidden control: %s\n' "$forbidden" >&2
    exit 1
  fi
done

if [ "$(grep -c '^kind: Deployment$' "$temporary/kubernetes.yaml")" -ne 2 ] ||
   [ "$(grep -c '^kind: ServiceAccount$' "$temporary/kubernetes.yaml")" -ne 2 ] ||
   [ "$(grep -c '^kind: Service$' "$temporary/kubernetes.yaml")" -ne 1 ]; then
  printf 'worker chart must render exactly two Deployments, two ServiceAccounts, and one internal Service\n' >&2
  exit 1
fi

for value in \
  'kind: CertificateRequestPolicy' \
  'driver: csi.cert-manager.io' \
  'spiffe://pqcscan.example/organizations/example-org/runners/worker-001' \
  'spiffe://pqcscan.example/organizations/example-org/credential-brokers/credential-broker-001' \
  'csi.cert-manager.io/key-algorithm: ECDSA' \
  'csi.cert-manager.io/key-size: "384"' \
  'csi.cert-manager.io/key-usages: "client auth"' \
  'csi.cert-manager.io/key-usages: "server auth"' \
  'csi.cert-manager.io/reuse-private-key: "false"' \
  'pqcscan-pqcscan-credential-broker.pqcscan-worker.svc' \
  'cr.username' \
  'privateKey:'
do
  require_text "$temporary/worker-cert-manager.yaml" "$value"
done

if [ "$(grep -c '^kind: CertificateRequestPolicy$' "$temporary/worker-cert-manager.yaml")" -ne 3 ]; then
  printf 'worker cert-manager mode must render exactly three role-bound approval policies\n' >&2
  exit 1
fi
first_policy_names="$(awk '/^kind: CertificateRequestPolicy$/{getline; getline; print $2}' "$temporary/worker-cert-manager.yaml" | sort)"
second_policy_names="$(awk '/^kind: CertificateRequestPolicy$/{getline; getline; print $2}' "$temporary/worker-cert-manager-second.yaml" | sort)"
if [ -z "$first_policy_names" ] || [ -z "$second_policy_names" ] || [ "$first_policy_names" = "$second_policy_names" ]; then
  printf 'worker cert-manager cluster-scoped policy names must be namespace-specific\n' >&2
  exit 1
fi
if grep -F -- 'kind: Secret' "$temporary/worker-cert-manager.yaml" >/dev/null; then
  printf 'worker cert-manager mode must not create Kubernetes Secrets\n' >&2
  exit 1
fi

require_text "$temporary/openshift.yaml" 'runAsNonRoot: true'
require_text "$temporary/openshift.yaml" 'seccompProfile:'
if grep -E -- 'runAs(User|Group):|fsGroup:' "$temporary/openshift.yaml" >/dev/null; then
  printf 'OpenShift profile must delegate numeric identity to the platform\n' >&2
  exit 1
fi

for value in \
  'mode: enforce' \
  'glob: "ghcr.io/fkadusei/pqcscan-worker**"' \
  'glob: "ghcr.io/fkadusei/pqcscan-controller@sha256:**"' \
  'glob: "ghcr.io/fkadusei/pqcscan-collector@sha256:**"' \
  'glob: "ghcr.io/fkadusei/pqcscan-collector-broker@sha256:**"' \
  'issuer: https://token.actions.githubusercontent.com' \
  'release-discovery-images\.yml@refs/tags/' \
  'signatureFormat: bundle' \
  'predicateType: https://sigstore.dev/cosign/sign/v1'
do
  require_text "$temporary/admission.yaml" "$value"
done

if worker_template \
  --set-string image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  > /dev/null 2>&1; then
  printf 'worker chart accepted the forbidden placeholder image digest\n' >&2
  exit 1
fi

if worker_template \
  --set-string broker.image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 \
  > /dev/null 2>&1; then
  printf 'worker chart accepted the forbidden broker placeholder image digest\n' >&2
  exit 1
fi

if worker_template \
  --set-string broker.image.repository=ghcr.io/fkadusei/pqcscan-worker > /dev/null 2>&1; then
  printf 'worker chart accepted a role-confused broker image repository\n' >&2
  exit 1
fi

if worker_template \
  --set-string identity.brokerServerSecretProviderClass=pqcscan-worker-client-identity > /dev/null 2>&1; then
  printf 'worker chart accepted one identity provider class for worker client and broker server\n' >&2
  exit 1
fi

if worker_template \
  --set-string broker.config.existingConfigMap=pqcscan-worker-config > /dev/null 2>&1; then
  printf 'worker chart accepted one ConfigMap as worker and broker authority\n' >&2
  exit 1
fi

if worker_template \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki > /dev/null 2>&1; then
  printf 'worker chart accepted one issuer for client and server purposes\n' >&2
  exit 1
fi

if worker_template \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki-server > /dev/null 2>&1; then
  printf 'worker chart accepted cert-manager mode without an organization identity\n' >&2
  exit 1
fi

if worker_template -f "$worker_chart/values-openshift.yaml" \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki-server \
  --set identity.certManager.organizationID=example-org > /dev/null 2>&1; then
  printf 'worker chart accepted unqualified cert-manager CSI mode on OpenShift\n' >&2
  exit 1
fi

if worker_template \
  --set broker.replicas=1 > /dev/null 2>&1; then
  printf 'worker chart accepted a single broker replica\n' >&2
  exit 1
fi

if worker_template \
  --set broker.service.port=443 > /dev/null 2>&1; then
  printf 'worker chart accepted a substituted broker service port\n' >&2
  exit 1
fi

if worker_template \
  --set broker.service.type=LoadBalancer > /dev/null 2>&1; then
  printf 'worker chart accepted a public broker service type\n' >&2
  exit 1
fi

for value in \
  'replicas: 2' \
  'kind: PodDisruptionBudget' \
  'minAvailable: 1' \
  'automountServiceAccountToken: false' \
  'driver: secrets-store.csi.k8s.io' \
  'runtimeClassName: "pqcscan-sandbox"' \
  'readOnlyRootFilesystem: true' \
  'topologySpreadConstraints:' \
  'ghcr.io/fkadusei/pqcscan-controller@sha256:aaaaaaaa' \
  'ghcr.io/fkadusei/pqcscan-collector@sha256:aaaaaaaa' \
  'ghcr.io/fkadusei/pqcscan-collector-broker@sha256:aaaaaaaa'
do
  require_text "$temporary/discovery.yaml" "$value"
done

for forbidden in 'privileged: true' 'hostNetwork: true' 'hostPID: true' 'hostPath:' '0.0.0.0/0' '::/0' ':latest'; do
  if grep -F -- "$forbidden" "$temporary/discovery.yaml" >/dev/null; then
    printf 'rendered discovery profile contains forbidden control: %s\n' "$forbidden" >&2
    exit 1
  fi
done

if "$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery >/dev/null 2>&1; then
  printf 'discovery chart rendered without approved image digests\n' >&2
  exit 1
fi

if "$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" \
  --set-string controller.image.repository=ghcr.io/fkadusei/pqcscan-collector >/dev/null 2>&1; then
  printf 'discovery chart accepted a role-confused controller image\n' >&2
  exit 1
fi

if grep -E -- 'runAs(User|Group):|fsGroup:' "$temporary/discovery-openshift.yaml" >/dev/null; then
  printf 'OpenShift discovery profile must delegate numeric identity to the platform\n' >&2
  exit 1
fi

for value in \
  'driver: csi.cert-manager.io' \
  'csi.cert-manager.io/issuer-name: "pqcscan-external-pki"' \
  'csi.cert-manager.io/issuer-name: "pqcscan-external-pki-server"' \
  'csi.cert-manager.io/key-algorithm: ECDSA' \
  'csi.cert-manager.io/key-size: "384"' \
  'csi.cert-manager.io/key-usages: "client auth"' \
  'csi.cert-manager.io/reuse-private-key: "false"' \
  'spiffe://pqcscan.example/organizations/example-org/discovery-controllers/discovery-controller-001' \
  'spiffe://pqcscan.example/organizations/example-org/repository-collectors/repository-collector-001' \
  'spiffe://pqcscan.example/organizations/example-org/credential-brokers/credential-broker-001' \
  'csi.cert-manager.io/dns-names: "pqcscan-discovery-pqcscan-collector-broker.pqcscan-discovery.svc"' \
  'csi.cert-manager.io/key-usages: "server auth"' \
  'kind: CertificateRequestPolicy' \
  'resources: ["certificaterequests"]' \
  'verbs: ["create"]' \
  'resources: ["certificaterequestpolicies"]' \
  'verbs: ["use"]' \
  'minDuration: 1h' \
  'maxDuration: 1h' \
  'dnsNames:' \
  'pqcscan-discovery-pqcscan-collector-broker.pqcscan-discovery.svc' \
  'privateKey: {algorithm: ECDSA, minSize: 384, maxSize: 384}'
do
  require_text "$temporary/discovery-cert-manager.yaml" "$value"
done

for forbidden in 'kind: Secret' 'cert sign' 'isCA: true' 'driver: secrets-store.csi.k8s.io'; do
  if grep -F -- "$forbidden" "$temporary/discovery-cert-manager.yaml" >/dev/null; then
    printf 'rendered cert-manager identity mode contains forbidden control: %s\n' "$forbidden" >&2
    exit 1
  fi
done

if grep -E '^[^#[:space:]].*apiVersion:' "$temporary/discovery-cert-manager.yaml" >/dev/null; then
  printf 'rendered cert-manager identity mode contains output before apiVersion\n' >&2
  exit 1
fi

if "$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" \
  --set identity.mode=certManagerCSI >/dev/null 2>&1; then
  printf 'cert-manager identity mode rendered without exact issuer and organization\n' >&2
  exit 1
fi

if "$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery \
  -f "$discovery_chart/values-openshift.yaml" \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki-server \
  --set identity.certManager.organizationID=example-org >/dev/null 2>&1; then
  printf 'cert-manager identity mode rendered for unqualified OpenShift profile\n' >&2
  exit 1
fi

if "$helm_bin" template pqcscan-discovery "$discovery_chart" --namespace pqcscan-discovery \
  --set-string controller.image.digest="$test_digest" \
  --set-string collector.image.digest="$test_digest" \
  --set-string broker.image.digest="$test_digest" \
  --set identity.mode=certManagerCSI \
  --set identity.certManager.issuerName=pqcscan-external-pki \
  --set identity.certManager.brokerServerIssuerName=pqcscan-external-pki \
  --set identity.certManager.organizationID=example-org >/dev/null 2>&1; then
  printf 'cert-manager identity mode accepted one issuer for client and broker server authority\n' >&2
  exit 1
fi

if worker_template \
  --set image.tag=latest > /dev/null 2>&1; then
  printf 'worker chart accepted an undeclared mutable image tag\n' >&2
  exit 1
fi

if worker_template \
  --set broker.image.tag=latest > /dev/null 2>&1; then
  printf 'worker chart accepted an undeclared mutable broker image tag\n' >&2
  exit 1
fi

worker_template --set namespace.create=false > "$temporary/existing-namespace.yaml"
if grep -E '^kind: Namespace$' "$temporary/existing-namespace.yaml" >/dev/null; then
  printf 'namespace.create=false still rendered a Namespace\n' >&2
  exit 1
fi

printf 'Helm worker, discovery workload, and admission package contracts passed\n'
