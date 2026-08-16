#!/bin/sh
set -eu

namespace="pqcscan-approver-test"
release="pqcscan-identity-test"
issuer="pqcscan-external-pki"
organization="example-org"
digest="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"
temporary="$(mktemp -d)"
rendered="$temporary/rendered.yaml"

cleanup() {
  kubectl delete -f "$rendered" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl delete namespace "$namespace" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

context="$(kubectl config current-context)"
if [ "$context" != "docker-desktop" ]; then printf 'refusing approval denial test on Kubernetes context %s\n' "$context" >&2; exit 1; fi
if kubectl get namespace "$namespace" >/dev/null 2>&1; then printf 'refusing to reuse existing namespace %s\n' "$namespace" >&2; exit 1; fi
export HELM_CONFIG_HOME="$PWD/.cache/helm/config" HELM_CACHE_HOME="$PWD/.cache/helm/cache" HELM_DATA_HOME="$PWD/.cache/helm/data"

kubectl create namespace "$namespace" >/dev/null
"$helm_binary" template "$release" deploy/helm/pqcscan-discovery-workloads \
  --namespace "$namespace" --set namespace.create=false \
  --set-string controller.image.digest="$digest" --set-string collector.image.digest="$digest" \
  --set identity.mode=certManagerCSI --set identity.certManager.issuerName="$issuer" \
  --set identity.certManager.organizationID="$organization" > "$rendered"
kubectl apply -f "$rendered" >/dev/null

controller_service_account="${release}-pqcscan-controller"
controller_uri="spiffe://pqcscan.example/organizations/${organization}/discovery-controllers/discovery-controller-001"
collector_uri="spiffe://pqcscan.example/organizations/${organization}/repository-collectors/repository-collector-001"

create_request() {
  name="$1"
  uri="$2"
  csr="$(openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -keyout /dev/null -subj / -addext "subjectAltName=URI:${uri}" 2>/dev/null | base64 | tr -d '\n')"
  printf '%s\n' \
    'apiVersion: cert-manager.io/v1' \
    'kind: CertificateRequest' \
    'metadata:' \
    "  name: ${name}" \
    "  namespace: ${namespace}" \
    'spec:' \
    "  request: ${csr}" \
    '  duration: 1h' \
    '  isCA: false' \
    '  usages:' \
    '    - client auth' \
    '  issuerRef:' \
    "    name: ${issuer}" \
    '    kind: Issuer' \
    '    group: cert-manager.io' | \
    kubectl --as="system:serviceaccount:${namespace}:${controller_service_account}" create -f - >/dev/null
}

create_request exact-controller "$controller_uri"
create_request role-confused-controller "$collector_uri"
kubectl -n "$namespace" wait certificaterequest/exact-controller --for=condition=Approved --timeout=30s >/dev/null
kubectl -n "$namespace" wait certificaterequest/role-confused-controller --for=condition=Denied --timeout=30s >/dev/null

if kubectl -n "$namespace" get certificaterequest exact-controller -o json | jq -e '.status.certificate != null and .status.certificate != ""' >/dev/null; then
  printf 'approved request unexpectedly produced a certificate without an issuer\n' >&2
  exit 1
fi
printf 'exact controller request approved, role-confused controller request denied, and no certificate issued.\n'
