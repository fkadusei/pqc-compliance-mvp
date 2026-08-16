#!/usr/bin/env bash
set -euo pipefail

for command_name in kubectl; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "$command_name is required" >&2
    exit 1
  fi
done

: "${PQC_SIGNATURE_TEST_DOCKER_CONFIG:?set PQC_SIGNATURE_TEST_DOCKER_CONFIG to a private docker config.json with read-only GHCR access}"
: "${PQC_SIGNATURE_TEST_IMAGE_REF:?set PQC_SIGNATURE_TEST_IMAGE_REF to an immutable pqcscan-worker digest}"

if [[ ! -r "$PQC_SIGNATURE_TEST_DOCKER_CONFIG" ]]; then
  echo "the Docker configuration is not readable" >&2
  exit 1
fi
if [[ ! "$PQC_SIGNATURE_TEST_IMAGE_REF" =~ ^ghcr\.io/fkadusei/pqcscan-worker@sha256:[0-9a-f]{64}$ ]]; then
  echo "PQC_SIGNATURE_TEST_IMAGE_REF must be the exact worker repository at a lowercase SHA-256 digest" >&2
  exit 1
fi

required_controller_image="ghcr.io/sigstore/policy-controller/policy-controller@sha256:0492bb264fb1d9bdc8e3f343ef542cc85b7dd7c7fd8d9524b453c2bd31a1d128"
controller_image="$(kubectl -n cosign-system get deployment policy-controller-webhook -o jsonpath='{.spec.template.spec.containers[0].image}' 2>/dev/null)"
if [[ "$controller_image" != "$required_controller_image" ]]; then
  echo "policy-controller must use the locally qualified v0.15.1 image digest" >&2
  exit 1
fi
if [[ "$(kubectl -n cosign-system get configmap config-policy-controller -o jsonpath='{.data.no-match-policy}' 2>/dev/null)" != "deny" ]]; then
  echo "policy-controller no-match-policy must be deny" >&2
  exit 1
fi
for webhook_configuration in \
  validatingwebhookconfiguration/policy.sigstore.dev \
  mutatingwebhookconfiguration/policy.sigstore.dev; do
  failure_policies="$(kubectl get "$webhook_configuration" -o jsonpath='{range .webhooks[*]}{.failurePolicy}{"\n"}{end}' 2>/dev/null)"
  if [[ -z "$failure_policies" ]] || grep -Fvxq 'Fail' <<<"$failure_policies"; then
    echo "$webhook_configuration must set every failurePolicy to Fail" >&2
    exit 1
  fi
done
for policy_name in \
  pqcscan-worker-release-signature \
  pqcscan-controller-release-signature \
  pqcscan-collector-release-signature; do
  if [[ "$(kubectl get clusterimagepolicy "$policy_name" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" != "True" ]]; then
    echo "$policy_name is not Ready" >&2
    exit 1
  fi
done
if [[ "$(kubectl get clusterimagepolicy pqcscan-worker-release-signature -o jsonpath='{.spec.authorities[0].signatureFormat}' 2>/dev/null)" != "bundle" ]]; then
  echo "pqcscan-worker-release-signature must require the Cosign v3 bundle format" >&2
  exit 1
fi
if [[ "$(kubectl get clusterimagepolicy pqcscan-worker-release-signature -o jsonpath='{.spec.authorities[0].attestations[0].predicateType}' 2>/dev/null)" != "https://sigstore.dev/cosign/sign/v1" ]]; then
  echo "pqcscan-worker-release-signature must require the Cosign signing predicate" >&2
  exit 1
fi

test_namespace="pqcscan-signature-test-$$"
cleanup() {
  kubectl delete namespace "$test_namespace" --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

kubectl create namespace "$test_namespace" >/dev/null
kubectl label namespace "$test_namespace" policy.sigstore.dev/include=true >/dev/null
kubectl create secret generic pqcscan-worker-registry \
  --namespace "$test_namespace" \
  --type=kubernetes.io/dockerconfigjson \
  --from-file=.dockerconfigjson="$PQC_SIGNATURE_TEST_DOCKER_CONFIG" >/dev/null

pull_secret_overrides='{"apiVersion":"v1","spec":{"imagePullSecrets":[{"name":"pqcscan-worker-registry"}]}}'

kubectl run pqcscan-signed-positive \
  --namespace "$test_namespace" \
  --image="$PQC_SIGNATURE_TEST_IMAGE_REF" \
  --restart=Never \
  --overrides="$pull_secret_overrides" \
  --dry-run=server -o name >/dev/null

if kubectl run pqcscan-unrelated-negative \
  --namespace "$test_namespace" \
  --image=registry.k8s.io/pause:3.10 \
  --restart=Never \
  --dry-run=server -o name >/dev/null 2>&1; then
  echo "unrelated image repository was unexpectedly admitted" >&2
  exit 1
fi

bad_image_ref="${PQC_SIGNATURE_TEST_IMAGE_REF%@sha256:*}@sha256:0000000000000000000000000000000000000000000000000000000000000001"
if kubectl run pqcscan-missing-digest-negative \
  --namespace "$test_namespace" \
  --image="$bad_image_ref" \
  --restart=Never \
  --overrides="$pull_secret_overrides" \
  --dry-run=server -o name >/dev/null 2>&1; then
  echo "unavailable worker digest was unexpectedly admitted" >&2
  exit 1
fi

echo "Kubernetes signature admission accepted the signed digest and rejected both negative cases"
