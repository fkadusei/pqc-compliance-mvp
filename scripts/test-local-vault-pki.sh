#!/bin/sh
set -eu

vault_image="hashicorp/vault@sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569"
vault_container="pqcscan-vault-local"
vault_service="pqcscan-vault-local"
namespace="pqcscan-vault-pki-test"
release="pqcscan-vault-pki-test"
issuer="pqcscan-external-pki"
broker_server_issuer="pqcscan-external-pki-server"
organization="example-org"
scope="${PQC_LOCAL_VAULT_SCOPE:-full}"
worker_release="pqcscan-release-pair"
vault_auth_service_account="pqcscan-vault-auth"
vault_auth_role="pqcscan-cert-manager"
vault_audience="vault://pqcscan-local"
helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"
temporary="$(mktemp -d)"
rendered="$temporary/role-policy.yaml"
vault_transport_ca="$temporary/vault-transport-ca.pem"
kubernetes_ca="$temporary/kubernetes-ca.pem"
pki_ca="$temporary/pki-ca.pem"
phase="preflight"
holder_image="alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce"
progress() { phase="$1"; printf 'Vault PKI phase: %s\n' "$phase"; }

cleanup() {
  status=$?
  kubectl delete -f "$rendered" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl delete clusterrolebinding "${release}-vault-token-review" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl delete namespace "$namespace" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  docker rm -f "$vault_container" >/dev/null 2>&1 || true
  rm -rf "$temporary"
  if [ "$status" -ne 0 ]; then printf 'Vault PKI drill failed during phase %s\n' "$phase" >&2; fi
}
trap cleanup EXIT HUP INT TERM

if [ ! -x "$helm_binary" ]; then printf 'pinned Helm is missing; run make install-helm first\n' >&2; exit 1; fi
case "$scope" in full|released-worker-pair) ;; *) printf 'unsupported local Vault test scope\n' >&2; exit 1 ;; esac
context="$(kubectl config current-context)"
if [ "$context" != "docker-desktop" ]; then printf 'refusing Vault PKI development test on Kubernetes context %s\n' "$context" >&2; exit 1; fi
if kubectl get namespace "$namespace" >/dev/null 2>&1; then printf 'refusing to reuse existing namespace %s\n' "$namespace" >&2; exit 1; fi
if docker inspect "$vault_container" >/dev/null 2>&1; then printf 'refusing to reuse existing container %s\n' "$vault_container" >&2; exit 1; fi

progress application-images
node_arch="$(kubectl get nodes -o jsonpath='{.items[0].status.nodeInfo.architecture}')"
case "$node_arch" in amd64|arm64) ;; *) printf 'unsupported local Kubernetes node architecture\n' >&2; exit 1 ;; esac
env GOCACHE="$PWD/.cache/go-build" GOOS=linux GOARCH="$node_arch" CGO_ENABLED=0 go build -trimpath -o "$temporary/pqcscan-controller" ./cmd/pqcscan-controller
env GOCACHE="$PWD/.cache/go-build" GOOS=linux GOARCH="$node_arch" CGO_ENABLED=0 go build -trimpath -o "$temporary/pqcscan-collector" ./cmd/pqcscan-collector
env GOCACHE="$PWD/.cache/go-build" GOOS=linux GOARCH="$node_arch" CGO_ENABLED=0 go build -trimpath -o "$temporary/pqcscan-collector-broker" ./cmd/pqcscan-collector-broker
env GOCACHE="$PWD/.cache/go-build" GOOS=linux GOARCH="$node_arch" CGO_ENABLED=0 go build -trimpath -o "$temporary/collector-broker-probe" ./scripts/helpers/collector-broker-probe
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-enrollment-projector" ./cmd/pqcscan-enrollment-projector
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-api" ./cmd/pqcscan-api
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-db" ./cmd/pqcscan-db
env GOCACHE="$PWD/.cache/go-build" GOOS=linux GOARCH="$node_arch" CGO_ENABLED=0 go build -trimpath \
  -o "$temporary/released-worker-pair-helper" ./scripts/helpers/released-worker-pair

root_token="$(openssl rand -hex 32)"
progress vault-start
docker run --detach --rm --name "$vault_container" \
  --hostname "$vault_service" --network kind --cap-add=IPC_LOCK \
  --publish 127.0.0.1:18200:8200 \
  --tmpfs /vault/tls:rw,noexec,nosuid,nodev,mode=0777 \
  --env "VAULT_DEV_ROOT_TOKEN_ID=$root_token" \
  "$vault_image" server -dev -dev-tls -dev-tls-cert-dir=/vault/tls \
  -dev-listen-address=0.0.0.0:8200 >/dev/null

for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  if docker exec "$vault_container" test -f /vault/tls/vault-ca.pem >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! docker exec "$vault_container" test -f /vault/tls/vault-ca.pem >/dev/null 2>&1; then
  printf 'Vault TLS development endpoint did not become ready\n' >&2
  exit 1
fi
docker exec "$vault_container" cat /vault/tls/vault-ca.pem > "$vault_transport_ca"
chmod 0444 "$vault_transport_ca"
curl --fail --silent --show-error --cacert "$vault_transport_ca" https://127.0.0.1:18200/v1/sys/health >/dev/null

vault() {
  docker exec \
    --env VAULT_ADDR=https://127.0.0.1:8200 \
    --env VAULT_CACERT=/vault/tls/vault-ca.pem \
    --env "VAULT_TOKEN=$root_token" \
    "$vault_container" vault "$@"
}
vault_quiet() {
  if vault "$@" >/dev/null; then
    return 0
  else
    code=$?
  fi
  printf 'Vault operation failed with code %s during phase %s\n' "$code" "$phase" >&2
  return "$code"
}

progress vault-pki
vault_quiet secrets enable -path=pki pki
vault_quiet secrets tune -max-lease-ttl=24h pki
vault_quiet write pki/root/generate/internal common_name="PQCScan Local Evaluation CA" ttl=24h key_type=ec key_bits=384
vault_quiet write pki/roles/pqcscan-workload-client \
  allowed_uri_sans="spiffe://pqcscan.example/organizations/*" \
  allow_any_name=false enforce_hostnames=false require_cn=false \
  key_type=ec key_bits=384 \
  client_flag=true server_flag=false max_ttl=1h
vault_quiet write pki/roles/pqcscan-workload-server \
  allowed_uri_sans="spiffe://pqcscan.example/organizations/*/credential-brokers/*" \
  allowed_domains="${release}-pqcscan-collector-broker.${namespace}.svc,${worker_release}-pqcscan-credential-broker.${namespace}.svc" allow_bare_domains=true \
  allow_any_name=false enforce_hostnames=false require_cn=false \
  key_type=ec key_bits=384 \
  client_flag=false server_flag=true max_ttl=1h
printf '%s\n' \
  'path "pki/sign/pqcscan-workload-client" {' \
  '  capabilities = ["update"]' \
  '}' \
  'path "pki/sign/pqcscan-workload-server" {' \
  '  capabilities = ["update"]' \
  '}' | docker exec -i \
    --env VAULT_ADDR=https://127.0.0.1:8200 \
    --env VAULT_CACERT=/vault/tls/vault-ca.pem \
    --env "VAULT_TOKEN=$root_token" \
  "$vault_container" vault policy write pqcscan-cert-sign - >/dev/null

progress kubernetes-auth
kubectl create namespace "$namespace" >/dev/null
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: ServiceAccount
metadata:
  name: $vault_auth_service_account
  namespace: $namespace
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ${release}-vault-token-review
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: system:auth-delegator
subjects:
  - kind: ServiceAccount
    name: $vault_auth_service_account
    namespace: $namespace
EOF
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 --decode > "$kubernetes_ca"
docker exec -i "$vault_container" sh -c 'umask 077; cat > /tmp/kubernetes-ca.pem' < "$kubernetes_ca"
vault_quiet auth enable kubernetes
reviewer_jwt="$(kubectl create token "$vault_auth_service_account" --namespace "$namespace" --duration 10m)"
if ! docker exec \
  --env VAULT_ADDR=https://127.0.0.1:8200 \
  --env VAULT_CACERT=/vault/tls/vault-ca.pem \
  --env "VAULT_TOKEN=$root_token" \
  --env "PQCSCAN_REVIEWER_JWT=$reviewer_jwt" \
  "$vault_container" sh -c \
  'vault write auth/kubernetes/config kubernetes_host=https://desktop-control-plane:6443 kubernetes_ca_cert=@/tmp/kubernetes-ca.pem disable_local_ca_jwt=true token_reviewer_jwt="$PQCSCAN_REVIEWER_JWT" >/dev/null 2>&1'; then
  unset reviewer_jwt
  printf 'Vault Issuer failed closed: VAULT_TOKEN_REVIEW_CONFIGURATION_FAILED\n' >&2
  exit 1
fi
unset reviewer_jwt
vault_quiet write "auth/kubernetes/role/$vault_auth_role" \
  "bound_service_account_names=$vault_auth_service_account" \
  "bound_service_account_namespaces=$namespace" \
  "audience=$vault_audience" \
  policies=pqcscan-cert-sign token_ttl=5m token_max_ttl=5m
vault read -field=certificate pki/cert/ca > "$pki_ca"
chmod 0444 "$pki_ca"

progress issuer-install
vault_ip="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$vault_container")"
case "$vault_ip" in 172.19.*) ;; *) printf 'unexpected Vault container address\n' >&2; exit 1 ;; esac
vault_ca_bundle="$(base64 < "$vault_transport_ca" | tr -d '\n')"
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: v1
kind: Service
metadata:
  name: $vault_service
  namespace: $namespace
spec:
  ports:
    - name: https
      port: 8200
      targetPort: 8200
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: $vault_service
  namespace: $namespace
  labels:
    kubernetes.io/service-name: $vault_service
addressType: IPv4
ports:
  - name: https
    protocol: TCP
    port: 8200
endpoints:
  - addresses: ["$vault_ip"]
    conditions: {ready: true}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: $vault_auth_service_account
  namespace: $namespace
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ${release}-vault-token-review
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: system:auth-delegator
subjects:
  - kind: ServiceAccount
    name: $vault_auth_service_account
    namespace: $namespace
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: ${release}-vault-token-request
  namespace: $namespace
rules:
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    resourceNames: ["$vault_auth_service_account"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: ${release}-vault-token-request
  namespace: $namespace
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: ${release}-vault-token-request
subjects:
  - kind: ServiceAccount
    name: cert-manager
    namespace: cert-manager
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: $issuer
  namespace: $namespace
spec:
  vault:
    server: https://${vault_service}:8200
    path: pki/sign/pqcscan-workload-client
    caBundle: $vault_ca_bundle
    auth:
      kubernetes:
        mountPath: /v1/auth/kubernetes
        role: $vault_auth_role
        serviceAccountRef:
          name: $vault_auth_service_account
          audiences: ["$vault_audience"]
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: $broker_server_issuer
  namespace: $namespace
spec:
  vault:
    server: https://${vault_service}:8200
    path: pki/sign/pqcscan-workload-server
    caBundle: $vault_ca_bundle
    auth:
      kubernetes:
        mountPath: /v1/auth/kubernetes
        role: $vault_auth_role
        serviceAccountRef:
          name: $vault_auth_service_account
          audiences: ["$vault_audience"]
EOF

if ! token_response="$(printf '{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"audiences":["%s"],"expirationSeconds":600}}' "$vault_audience" | \
  kubectl --as=system:serviceaccount:cert-manager:cert-manager create --raw \
  "/api/v1/namespaces/${namespace}/serviceaccounts/${vault_auth_service_account}/token" -f - 2>/dev/null)"; then
  printf 'Vault Issuer failed closed: CERT_MANAGER_TOKEN_REQUEST_DENIED\n' >&2
  exit 1
fi
test_jwt="$(printf '%s' "$token_response" | jq -er '.status.token')"
unset token_response
if ! docker exec \
  --env VAULT_ADDR=https://127.0.0.1:8200 \
  --env VAULT_CACERT=/vault/tls/vault-ca.pem \
  --env "PQCSCAN_TEST_JWT=$test_jwt" \
  "$vault_container" sh -c \
  'vault write auth/kubernetes/login role=pqcscan-cert-manager jwt="$PQCSCAN_TEST_JWT" >/dev/null 2>&1'; then
  unset test_jwt
  printf 'Vault Issuer failed closed: VAULT_KUBERNETES_AUTH_PREFLIGHT_DENIED\n' >&2
  exit 1
fi
unset test_jwt

export HELM_CONFIG_HOME="$PWD/.cache/helm/config" HELM_CACHE_HOME="$PWD/.cache/helm/cache" HELM_DATA_HOME="$PWD/.cache/helm/data"
if [ "$scope" = "released-worker-pair" ]; then
  "$helm_binary" template "$worker_release" deploy/helm/pqcscan-worker \
    --namespace "$namespace" --set namespace.create=false \
    --set identity.mode=certManagerCSI --set identity.certManager.issuerName="$issuer" \
    --set identity.certManager.brokerServerIssuerName="$broker_server_issuer" \
    --set identity.certManager.organizationID="$organization" \
    --show-only templates/service-account.yaml \
    --show-only templates/certificate-request-policies.yaml > "$rendered"
else
  "$helm_binary" template "$release" deploy/helm/pqcscan-discovery-workloads \
    --namespace "$namespace" --set namespace.create=false \
    --set-string controller.image.digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
    --set-string collector.image.digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
    --set-string broker.image.digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
    --set identity.mode=certManagerCSI --set identity.certManager.issuerName="$issuer" \
    --set identity.certManager.brokerServerIssuerName="$broker_server_issuer" \
    --set identity.certManager.organizationID="$organization" \
    --show-only templates/service-accounts.yaml \
    --show-only templates/certificate-request-policies.yaml > "$rendered"
fi
kubectl apply -f "$rendered" >/dev/null
issuer_ready=false
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ "$(kubectl -n "$namespace" get "issuer/$issuer" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = "True" ] && \
    [ "$(kubectl -n "$namespace" get "issuer/$broker_server_issuer" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = "True" ]; then
    issuer_ready=true
    break
  fi
  sleep 2
done
if [ "$issuer_ready" != true ]; then
  issuer_message="$(kubectl -n "$namespace" get "issuer/$issuer" -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}' 2>/dev/null || true)"
  case "$issuer_message" in
    *x509*|*certificate*) code=VAULT_TRANSPORT_TRUST_FAILED ;;
    *connect*|*refused*|*timeout*|*no\ such\ host*) code=VAULT_UNAVAILABLE ;;
    *403*|*permission*|*denied*|*login*) code=VAULT_KUBERNETES_AUTH_DENIED ;;
    *) code=VAULT_ISSUER_NOT_READY ;;
  esac
  printf 'Vault Issuer failed closed: %s\n' "$code" >&2
  exit 1
fi

if [ "$scope" = "released-worker-pair" ]; then
  progress released-worker-pair
  : "${PQC_RELEASE_TEST_DOCKER_CONFIG:?set a private one-host Docker config for released image pulls}"
  initial_worker_crl="$temporary/worker-client-crl-initial.pem"
  rotated_worker_crl="$temporary/worker-client-crl-rotated.pem"
  curl --fail --silent --show-error --cacert "$vault_transport_ca" \
    https://127.0.0.1:18200/v1/pki/crl/pem > "$initial_worker_crl"
  crl_rotation_key="$temporary/crl-rotation.key.pem"
  crl_rotation_csr="$temporary/crl-rotation.csr.pem"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
    -keyout "$crl_rotation_key" -out "$crl_rotation_csr" -subj / \
    -addext "subjectAltName=URI:spiffe://pqcscan.example/organizations/${organization}/runners/crl-rotation" >/dev/null 2>&1
  chmod 0600 "$crl_rotation_key" "$crl_rotation_csr"
  docker exec -i "$vault_container" sh -c 'umask 077; cat > /tmp/pqcscan-crl-rotation.csr' < "$crl_rotation_csr"
  crl_rotation_serial="$(vault write -format=json pki/sign/pqcscan-workload-client \
    csr=@/tmp/pqcscan-crl-rotation.csr ttl=5m | jq -er '.data.serial_number')"
  rm -f "$crl_rotation_key" "$crl_rotation_csr"
  docker exec "$vault_container" rm -f /tmp/pqcscan-crl-rotation.csr
  vault_quiet write pki/revoke "serial_number=$crl_rotation_serial"
  unset crl_rotation_serial
  curl --fail --silent --show-error --cacert "$vault_transport_ca" \
    https://127.0.0.1:18200/v1/pki/crl/pem > "$rotated_worker_crl"
  chmod 0444 "$initial_worker_crl" "$rotated_worker_crl"
  openssl crl -in "$initial_worker_crl" -noout -verify -CAfile "$pki_ca" >/dev/null
  openssl crl -in "$rotated_worker_crl" -noout -verify -CAfile "$pki_ca" >/dev/null
  if [ "$(openssl crl -in "$initial_worker_crl" -noout -crlnumber)" = "$(openssl crl -in "$rotated_worker_crl" -noout -crlnumber)" ]; then
    printf 'Vault CRL rotation did not advance the public CRL number\n' >&2
    exit 1
  fi
  PQC_RELEASE_TEST_NAMESPACE="$namespace" \
  PQC_RELEASE_TEST_RELEASE="$worker_release" \
  PQC_RELEASE_TEST_ORGANIZATION="$organization" \
  PQC_RELEASE_TEST_ISSUER="$issuer" \
  PQC_RELEASE_TEST_SERVER_ISSUER="$broker_server_issuer" \
  PQC_RELEASE_TEST_DOCKER_CONFIG="$PQC_RELEASE_TEST_DOCKER_CONFIG" \
  PQC_RELEASE_TEST_HELPER="$temporary/released-worker-pair-helper" \
  PQC_RELEASE_TEST_PROJECTOR="$temporary/pqcscan-enrollment-projector" \
  PQC_RELEASE_TEST_INITIAL_CRL="$initial_worker_crl" \
  PQC_RELEASE_TEST_ROTATED_CRL="$rotated_worker_crl" \
  PQC_RELEASE_TEST_TEMPORARY="$temporary" \
  PQC_RELEASE_TEST_HELM="$helm_binary" \
  ./scripts/test-local-released-worker-pair.sh
  progress released-worker-pair-complete
  exit 0
fi

progress application-identity-mounts
controller_uri="spiffe://pqcscan.example/organizations/${organization}/discovery-controllers/discovery-controller-001"
collector_uri="spiffe://pqcscan.example/organizations/${organization}/repository-collectors/repository-collector-001"
broker_uri="spiffe://pqcscan.example/organizations/${organization}/credential-brokers/credential-broker-001"
broker_dns_name="${release}-pqcscan-collector-broker.${namespace}.svc"
cat <<EOF | kubectl apply -f - >/dev/null
apiVersion: batch/v1
kind: Job
metadata: {name: controller-identity-check, namespace: $namespace}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: ${release}-pqcscan-controller
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532}
      containers:
        - name: controller
          image: $holder_image
          imagePullPolicy: IfNotPresent
          command: ["sleep", "900"]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
          volumeMounts: [{name: identity, mountPath: /identity, readOnly: true}, {name: executable, mountPath: /work}]
      volumes:
        - name: executable
          emptyDir: {medium: Memory, sizeLimit: 32Mi}
        - name: identity
          csi:
            driver: csi.cert-manager.io
            readOnly: true
            volumeAttributes: &clientIdentity
              csi.cert-manager.io/issuer-name: $issuer
              csi.cert-manager.io/issuer-kind: Issuer
              csi.cert-manager.io/issuer-group: cert-manager.io
              csi.cert-manager.io/uri-sans: $controller_uri
              csi.cert-manager.io/key-algorithm: ECDSA
              csi.cert-manager.io/key-size: "384"
              csi.cert-manager.io/key-encoding: PKCS8
              csi.cert-manager.io/key-usages: client auth
              csi.cert-manager.io/duration: 1h
              csi.cert-manager.io/renew-before: 59m
              csi.cert-manager.io/reuse-private-key: "false"
              csi.cert-manager.io/certificate-file: tls.crt
              csi.cert-manager.io/privatekey-file: tls.key
              csi.cert-manager.io/ca-file: ca.crt
              csi.cert-manager.io/fs-group: "65532"
---
apiVersion: batch/v1
kind: Job
metadata: {name: collector-identity-check, namespace: $namespace}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: ${release}-pqcscan-collector
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532}
      containers:
        - name: collector
          image: $holder_image
          imagePullPolicy: IfNotPresent
          command: ["sleep", "900"]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
          volumeMounts: [{name: identity, mountPath: /identity, readOnly: true}, {name: executable, mountPath: /work}]
      volumes:
        - name: executable
          emptyDir: {medium: Memory, sizeLimit: 32Mi}
        - name: identity
          csi:
            driver: csi.cert-manager.io
            readOnly: true
            volumeAttributes:
              csi.cert-manager.io/issuer-name: $issuer
              csi.cert-manager.io/issuer-kind: Issuer
              csi.cert-manager.io/issuer-group: cert-manager.io
              csi.cert-manager.io/uri-sans: $collector_uri
              csi.cert-manager.io/key-algorithm: ECDSA
              csi.cert-manager.io/key-size: "384"
              csi.cert-manager.io/key-encoding: PKCS8
              csi.cert-manager.io/key-usages: client auth
              csi.cert-manager.io/duration: 1h
              csi.cert-manager.io/renew-before: 59m
              csi.cert-manager.io/reuse-private-key: "false"
              csi.cert-manager.io/certificate-file: tls.crt
              csi.cert-manager.io/privatekey-file: tls.key
              csi.cert-manager.io/ca-file: ca.crt
              csi.cert-manager.io/fs-group: "65532"
---
apiVersion: batch/v1
kind: Job
metadata: {name: broker-identity-check, namespace: $namespace}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: ${release}-pqcscan-collector-broker
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532}
      containers:
        - name: broker
          image: $holder_image
          imagePullPolicy: IfNotPresent
          command: ["sleep", "900"]
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
          volumeMounts: [{name: client, mountPath: /client, readOnly: true}, {name: server, mountPath: /server, readOnly: true}, {name: executable, mountPath: /work}]
      volumes:
        - name: executable
          emptyDir: {medium: Memory, sizeLimit: 32Mi}
        - name: client
          csi:
            driver: csi.cert-manager.io
            readOnly: true
            volumeAttributes:
              csi.cert-manager.io/issuer-name: $issuer
              csi.cert-manager.io/issuer-kind: Issuer
              csi.cert-manager.io/issuer-group: cert-manager.io
              csi.cert-manager.io/uri-sans: $broker_uri
              csi.cert-manager.io/key-algorithm: ECDSA
              csi.cert-manager.io/key-size: "384"
              csi.cert-manager.io/key-encoding: PKCS8
              csi.cert-manager.io/key-usages: client auth
              csi.cert-manager.io/duration: 1h
              csi.cert-manager.io/renew-before: 59m
              csi.cert-manager.io/reuse-private-key: "false"
              csi.cert-manager.io/certificate-file: tls.crt
              csi.cert-manager.io/privatekey-file: tls.key
              csi.cert-manager.io/ca-file: ca.crt
              csi.cert-manager.io/fs-group: "65532"
        - name: server
          csi:
            driver: csi.cert-manager.io
            readOnly: true
            volumeAttributes:
              csi.cert-manager.io/issuer-name: $broker_server_issuer
              csi.cert-manager.io/issuer-kind: Issuer
              csi.cert-manager.io/issuer-group: cert-manager.io
              csi.cert-manager.io/uri-sans: $broker_uri
              csi.cert-manager.io/dns-names: $broker_dns_name
              csi.cert-manager.io/key-algorithm: ECDSA
              csi.cert-manager.io/key-size: "384"
              csi.cert-manager.io/key-encoding: PKCS8
              csi.cert-manager.io/key-usages: server auth
              csi.cert-manager.io/duration: 1h
              csi.cert-manager.io/renew-before: 59m
              csi.cert-manager.io/reuse-private-key: "false"
              csi.cert-manager.io/certificate-file: tls.crt
              csi.cert-manager.io/privatekey-file: tls.key
              csi.cert-manager.io/ca-file: ca.crt
              csi.cert-manager.io/fs-group: "65532"
EOF
for job in controller-identity-check collector-identity-check broker-identity-check; do
  pod="$(kubectl -n "$namespace" get pods -l "job-name=$job" -o jsonpath='{.items[0].metadata.name}')"
  if ! kubectl -n "$namespace" wait "pod/$pod" --for=condition=Ready --timeout=90s >/dev/null; then
    kubectl -n "$namespace" describe "pod/$pod" >&2 || true
    printf 'real application identity mount failed closed: %s\n' "$job" >&2
    exit 1
  fi
  case "$job" in
    controller-identity-check) executable=pqcscan-controller ;;
    collector-identity-check) executable=pqcscan-collector ;;
    broker-identity-check) executable=pqcscan-collector-broker ;;
    *) printf 'unknown identity-check workload\n' >&2; exit 1 ;;
  esac
  kubectl -n "$namespace" cp "$temporary/$executable" "$pod:/work/$executable" >/dev/null
done
controller_pod="$(kubectl -n "$namespace" get pods -l job-name=controller-identity-check -o jsonpath='{.items[0].metadata.name}')"
if ! controller_output="$(kubectl -n "$namespace" exec "$controller_pod" -- /work/pqcscan-controller identity-check --certificate-file /identity/tls.crt --private-key-file /identity/tls.key --ca-file /identity/ca.crt --server-name control-plane.pqcscan.example --spiffe-id "$controller_uri")"; then
  kubectl -n "$namespace" exec "$controller_pod" -- ls -ln /identity >&2 || true
  kubectl -n "$namespace" exec "$controller_pod" -- ls -lnL /identity >&2 || true
  kubectl -n "$namespace" get certificaterequests -o custom-columns='NAME:.metadata.name,USERNAME:.spec.username,APPROVED:.status.conditions[?(@.type=="Approved")].status,READY:.status.conditions[?(@.type=="Ready")].status' >&2 || true
  printf 'controller real-binary identity validation failed closed\n' >&2
  exit 1
fi
collector_output="$(kubectl -n "$namespace" exec "$(kubectl -n "$namespace" get pods -l job-name=collector-identity-check -o jsonpath='{.items[0].metadata.name}')" -- /work/pqcscan-collector identity-check --certificate-file /identity/tls.crt --private-key-file /identity/tls.key --ca-file /identity/ca.crt --server-name "$broker_dns_name" --spiffe-id "$collector_uri")"
broker_output="$(kubectl -n "$namespace" exec "$(kubectl -n "$namespace" get pods -l job-name=broker-identity-check -o jsonpath='{.items[0].metadata.name}')" -- /work/pqcscan-collector-broker identity-check --client-certificate-file /client/tls.crt --client-private-key-file /client/tls.key --client-ca-file /client/ca.crt --control-plane-name control-plane.pqcscan.example --client-spiffe-id "$broker_uri" --server-certificate-file /server/tls.crt --server-private-key-file /server/tls.key --server-ca-file /server/ca.crt --server-name "$broker_dns_name" --server-spiffe-id "$broker_uri")"
if [ "$controller_output" != "workload identity ready" ] || [ "$collector_output" != "workload identity ready" ] || [ "$broker_output" != "workload identities ready" ]; then
  printf 'real application identity check emitted unexpected output\n' >&2
  exit 1
fi
if kubectl -n "$namespace" exec "$(kubectl -n "$namespace" get pods -l job-name=controller-identity-check -o jsonpath='{.items[0].metadata.name}')" -- /work/pqcscan-controller identity-check --certificate-file /identity/tls.crt --private-key-file /identity/tls.key --ca-file /identity/ca.crt --server-name control-plane.pqcscan.example --spiffe-id "$collector_uri" >/dev/null 2>&1; then
  printf 'controller application accepted a collector SPIFFE role\n' >&2
  exit 1
fi

progress enrollment-synchronization
collector_pod="$(kubectl -n "$namespace" get pods -l job-name=collector-identity-check -o jsonpath='{.items[0].metadata.name}')"
broker_pod="$(kubectl -n "$namespace" get pods -l job-name=broker-identity-check -o jsonpath='{.items[0].metadata.name}')"
kubectl -n "$namespace" cp "$temporary/collector-broker-probe" "$collector_pod:/work/collector-broker-probe" >/dev/null
kubectl -n "$namespace" exec "$controller_pod" -- cat /identity/tls.crt > "$temporary/controller.crt"
kubectl -n "$namespace" exec "$collector_pod" -- cat /identity/tls.crt > "$temporary/collector.crt"
kubectl -n "$namespace" exec "$broker_pod" -- cat /client/tls.crt > "$temporary/broker-client.crt"
chmod 0600 "$temporary/controller.crt" "$temporary/collector.crt" "$temporary/broker-client.crt"
cat > "$temporary/enrollment-plan.json" <<EOF
{"schema_version":"1.0.0","trust_domain":"pqcscan.example","entries":[
  {"spiffe_id":"$controller_uri","certificate_files":["$temporary/controller.crt"]},
  {"spiffe_id":"$collector_uri","certificate_files":["$temporary/collector.crt"]},
  {"spiffe_id":"$broker_uri","certificate_files":["$temporary/broker-client.crt"]}
]}
EOF
chmod 0600 "$temporary/enrollment-plan.json"
"$temporary/pqcscan-enrollment-projector" run --plan "$temporary/enrollment-plan.json" \
  --output "$temporary/workload-identities.json" --interval-seconds 1 > "$temporary/projector.log" &
projector_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ -s "$temporary/workload-identities.json" ]; then break; fi
  sleep 1
done
if [ ! -s "$temporary/workload-identities.json" ]; then
  kill -TERM "$projector_pid" >/dev/null 2>&1 || true
  wait "$projector_pid" >/dev/null 2>&1 || true
  printf 'enrollment projector did not publish a registry\n' >&2
  exit 1
fi
sleep 2
kill -TERM "$projector_pid"
wait "$projector_pid"
if [ "$(grep -c '^enrollment registry synchronized$' "$temporary/projector.log")" -lt 2 ]; then
  printf 'long-running enrollment projector did not resynchronize\n' >&2
  exit 1
fi
jq -e --arg controller "$controller_uri" --arg collector "$collector_uri" --arg broker "$broker_uri" '
  .schema_version == "1.0.0" and .trust_domain == "pqcscan.example" and
  ([.identities[].spiffe_id] | sort) == ([$controller, $collector, $broker] | sort) and
  (.identities | length) == 3 and
  all(.identities[]; (.certificate_sha384 | test("^[0-9a-f]{96}$")))
' "$temporary/workload-identities.json" >/dev/null
cat > "$temporary/substituted-plan.json" <<EOF
{"schema_version":"1.0.0","trust_domain":"pqcscan.example","entries":[
  {"spiffe_id":"$collector_uri","certificate_files":["$temporary/controller.crt"]}
]}
EOF
chmod 0600 "$temporary/substituted-plan.json"
if "$temporary/pqcscan-enrollment-projector" run --plan "$temporary/substituted-plan.json" \
  --output "$temporary/substituted-identities.json" --interval-seconds 1 >/dev/null 2>&1; then
  printf 'enrollment projector accepted certificate-controlled role substitution\n' >&2
  exit 1
fi
if [ -e "$temporary/substituted-identities.json" ]; then
  printf 'failed enrollment projection published authority\n' >&2
  exit 1
fi

progress live-csi-service-lifecycle
PQC_LIFECYCLE_TEMPORARY="$temporary" \
PQC_LIFECYCLE_NAMESPACE="$namespace" \
PQC_LIFECYCLE_ORGANIZATION="$organization" \
PQC_LIFECYCLE_CONTROLLER_POD="$controller_pod" \
PQC_LIFECYCLE_COLLECTOR_POD="$collector_pod" \
PQC_LIFECYCLE_BROKER_POD="$broker_pod" \
PQC_LIFECYCLE_CONTROLLER_URI="$controller_uri" \
PQC_LIFECYCLE_COLLECTOR_URI="$collector_uri" \
PQC_LIFECYCLE_BROKER_URI="$broker_uri" \
PQC_LIFECYCLE_BROKER_SERVER_NAME="$broker_dns_name" \
PQC_LIFECYCLE_CLIENT_CA="$pki_ca" \
PQC_LIFECYCLE_VAULT_CONTAINER="$vault_container" \
PQC_LIFECYCLE_VAULT_ROOT_TOKEN="$root_token" \
PQC_LIFECYCLE_VAULT_TRANSPORT_CA="$vault_transport_ca" \
./scripts/test-local-csi-service-lifecycle.sh

progress certificate-issuance
controller_service_account="${release}-pqcscan-controller"
controller_uri="spiffe://pqcscan.example/organizations/${organization}/discovery-controllers/discovery-controller-001"
broker_service_account="${release}-pqcscan-collector-broker"
broker_uri="spiffe://pqcscan.example/organizations/${organization}/credential-brokers/credential-broker-001"
broker_dns_name="${release}-pqcscan-collector-broker.${namespace}.svc"

create_request() {
  name="$1"
  csr_file="$2"
  request_uri="$3"
  request_usage="$4"
  request_issuer="$5"
  request_service_account="$6"
  request_sans="URI:${request_uri}"
  if [ "$request_usage" = "server auth" ]; then request_sans="DNS:${broker_dns_name},${request_sans}"; fi
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \
    -keyout /dev/null -subj / -addext "subjectAltName=${request_sans}" \
    -out "$csr_file" 2>/dev/null
  csr="$(base64 < "$csr_file" | tr -d '\n')"
  cat <<EOF | kubectl --as="system:serviceaccount:${namespace}:${request_service_account}" create -f - >/dev/null
apiVersion: cert-manager.io/v1
kind: CertificateRequest
metadata:
  name: $name
  namespace: $namespace
spec:
  request: $csr
  duration: 1h
  isCA: false
  usages: ["$request_usage"]
  issuerRef:
    name: $request_issuer
    kind: Issuer
    group: cert-manager.io
EOF
}

issue_and_verify() {
  name="$1"
  request_uri="$2"
  request_usage="$3"
  request_issuer="$4"
  request_service_account="$5"
  csr_file="$temporary/${name}.csr.pem"
  cert_file="$temporary/${name}.cert.pem"
  progress "${name}-create"
  create_request "$name" "$csr_file" "$request_uri" "$request_usage" "$request_issuer" "$request_service_account"
  kubectl -n "$namespace" wait "certificaterequest/$name" --for=condition=Approved --timeout=15s >/dev/null
  progress "${name}-sign"
  if ! kubectl -n "$namespace" wait "certificaterequest/$name" --for=condition=Ready --timeout=20s >/dev/null; then
    request_status="$(kubectl -n "$namespace" get "certificaterequest/$name" -o json 2>/dev/null || true)"
    reasons="$(printf '%s' "$request_status" | jq -r '[.status.conditions[]?.reason] | join(",")' 2>/dev/null || true)"
    messages="$(printf '%s' "$request_status" | jq -r '[.status.conditions[]?.message] | join(" ")' 2>/dev/null || true)"
    event_reasons="$(kubectl -n "$namespace" get events --field-selector "involvedObject.kind=CertificateRequest,involvedObject.name=$name" -o json 2>/dev/null | jq -r '[.items[]?.reason] | unique | join(",")' 2>/dev/null || true)"
    event_messages="$(kubectl -n "$namespace" get events --field-selector "involvedObject.kind=CertificateRequest,involvedObject.name=$name" -o json 2>/dev/null | jq -r '[.items[]? | select(.reason == "SigningError") | .message] | unique | join(" ")' 2>/dev/null || true)"
    unset request_status
    diagnostic="$reasons $messages $event_reasons $event_messages"
    case "$diagnostic" in
      *permission*|*denied*|*403*) code=VAULT_SIGNING_AUTHORITY_DENIED ;;
      *"no handler for route"*|*"unsupported path"*) code=VAULT_SIGNING_PATH_UNAVAILABLE ;;
      *"allowed_uri_sans"*|*"URI SAN"*|*"uri_sans"*) code=VAULT_ROLE_REJECTED_URI_SAN ;;
      *"common name"*|*"common_name"*) code=VAULT_ROLE_REJECTED_COMMON_NAME ;;
      *"certificate request contains fields beyond those allowed"*) code=VAULT_ROLE_REJECTED_CSR_FIELDS ;;
      *"failed to login"*|*"Kubernetes auth"*) code=VAULT_KUBERNETES_LOGIN_FAILED ;;
      *URI*|*uri*|*subject*|*name*) code=VAULT_ROLE_REJECTED_IDENTITY ;;
      *VaultError*) code=VAULT_SIGNING_FAILED ;;
      *Denied*) code=REQUEST_POLICY_DENIED ;;
      *) code=CERTIFICATE_NOT_READY ;;
    esac
    case "$event_reasons" in
      ""|WaitingForApproval) ;;
      *) printf 'certificate issuance event class: %s\n' "$event_reasons" >&2 ;;
    esac
    safe_detail="$(printf '%s' "$event_messages" | tr '\n\r' '  ' | sed -E \
      -e 's/-----BEGIN [^-]+-----.*-----END [^-]+-----/[REDACTED_PEM]/g' \
      -e 's/eyJ[A-Za-z0-9_.-]{20,}/[REDACTED_JWT]/g' \
      -e 's/hvs\.[A-Za-z0-9_-]+/[REDACTED_VAULT_TOKEN]/g' \
      -e 's/([Tt]oken|[Bb]earer|jwt)[=: ][^ ,;]+/\1=[REDACTED]/g' | cut -c1-1000)"
    if [ -n "$safe_detail" ]; then
      printf 'certificate issuance detail (redacted): %s\n' "$safe_detail" >&2
    fi
    unset reasons messages event_reasons event_messages diagnostic safe_detail
    printf 'certificate issuance failed closed: %s\n' "$code" >&2
    exit 1
  fi
  progress "${name}-verify"
  kubectl -n "$namespace" get certificaterequest "$name" -o jsonpath='{.status.certificate}' | base64 --decode > "$cert_file"
  openssl verify -CAfile "$pki_ca" "$cert_file" >/dev/null
  openssl x509 -in "$cert_file" -noout -ext subjectAltName | grep -F "URI:${request_uri}" >/dev/null
  case "$request_usage" in
    "client auth") purpose=sslclient ;;
    "server auth")
      purpose=sslserver
      openssl x509 -in "$cert_file" -noout -ext subjectAltName | grep -F "DNS:${broker_dns_name}" >/dev/null
      ;;
    *) printf 'unsupported verification usage\n' >&2; exit 1 ;;
  esac
  openssl verify -purpose "$purpose" -CAfile "$pki_ca" "$cert_file" >/dev/null
  cert_public="$(openssl x509 -in "$cert_file" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha384)"
  csr_public="$(openssl req -in "$csr_file" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha384)"
  if [ "$cert_public" != "$csr_public" ]; then printf 'issued certificate public key does not match request\n' >&2; exit 1; fi
}

issue_and_verify issued-controller-1 "$controller_uri" "client auth" "$issuer" "$controller_service_account"
issue_and_verify issued-controller-2 "$controller_uri" "client auth" "$issuer" "$controller_service_account"
issue_and_verify issued-broker-server "$broker_uri" "server auth" "$broker_server_issuer" "$broker_service_account"
serial_one="$(openssl x509 -in "$temporary/issued-controller-1.cert.pem" -noout -serial | cut -d= -f2)"
serial_two="$(openssl x509 -in "$temporary/issued-controller-2.cert.pem" -noout -serial | cut -d= -f2)"
key_one="$(openssl x509 -in "$temporary/issued-controller-1.cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha384)"
key_two="$(openssl x509 -in "$temporary/issued-controller-2.cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | openssl dgst -sha384)"
if [ "$serial_one" = "$serial_two" ] || [ "$key_one" = "$key_two" ]; then printf 'reissuance did not produce fresh public identity\n' >&2; exit 1; fi

progress certificate-revocation
vault_serial_one="$(printf '%s' "$serial_one" | sed -E 's/(..)/\1:/g; s/:$//')"
vault_quiet write pki/revoke "serial_number=$vault_serial_one"
unset vault_serial_one
curl --fail --silent --show-error --cacert "$vault_transport_ca" https://127.0.0.1:18200/v1/pki/crl/pem > "$temporary/pki.crl.pem"
if openssl verify -crl_check -CAfile "$pki_ca" -CRLfile "$temporary/pki.crl.pem" "$temporary/issued-controller-1.cert.pem" >/dev/null 2>&1; then
  printf 'revoked certificate still verified against current CRL\n' >&2
  exit 1
fi

docker rm -f "$vault_container" >/dev/null
unset root_token
progress signer-outage
create_request signer-outage "$temporary/signer-outage.csr.pem" "$controller_uri" "client auth" "$issuer" "$controller_service_account"
kubectl -n "$namespace" wait certificaterequest/signer-outage --for=condition=Approved --timeout=30s >/dev/null
sleep 5
if kubectl -n "$namespace" get certificaterequest signer-outage -o json | jq -e '.status.certificate != null and .status.certificate != ""' >/dev/null; then
  printf 'signer outage unexpectedly produced a certificate\n' >&2
  exit 1
fi
if kubectl -n "$namespace" get secrets -o name | grep . >/dev/null; then
  printf 'local signer test unexpectedly created a Kubernetes Secret\n' >&2
  exit 1
fi

printf 'external Vault PKI issued fresh client and separately authorized broker-server certificates, published revocation, failed closed on outage, and created no Kubernetes Secret.\n'
