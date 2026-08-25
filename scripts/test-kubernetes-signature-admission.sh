#!/usr/bin/env bash
set -euo pipefail

for command_name in kubectl jq; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "$command_name is required" >&2
    exit 1
  fi
done

: "${PQC_SIGNATURE_TEST_DOCKER_CONFIG:?set PQC_SIGNATURE_TEST_DOCKER_CONFIG to a private docker config.json with read-only GHCR access}"

if [[ ! -r "$PQC_SIGNATURE_TEST_DOCKER_CONFIG" ]]; then
  echo "the Docker configuration is not readable" >&2
  exit 1
fi
if ! jq -e '
  type == "object" and
  (keys == ["auths"]) and
  (.auths | type == "object") and
  ((.auths | keys) == ["ghcr.io"]) and
  (.auths["ghcr.io"] | type == "object") and
  ((.auths["ghcr.io"] | keys) == ["auth"]) and
  (.auths["ghcr.io"].auth | type == "string" and length > 0)
' "$PQC_SIGNATURE_TEST_DOCKER_CONFIG" >/dev/null; then
  echo "the Docker configuration must contain only one inline ghcr.io auth entry" >&2
  exit 1
fi

worker_ref="${PQC_SIGNATURE_TEST_IMAGE_REF:-}"
worker_broker_ref="${PQC_SIGNATURE_TEST_WORKER_BROKER_IMAGE_REF:-}"
controller_ref="${PQC_SIGNATURE_TEST_CONTROLLER_IMAGE_REF:-}"
collector_ref="${PQC_SIGNATURE_TEST_COLLECTOR_IMAGE_REF:-}"
broker_ref="${PQC_SIGNATURE_TEST_BROKER_IMAGE_REF:-}"

if [[ -n "$worker_ref" ]] && [[ ! "$worker_ref" =~ ^ghcr\.io/fkadusei/pqcscan-worker@sha256:[0-9a-f]{64}$ ]]; then
  echo "PQC_SIGNATURE_TEST_IMAGE_REF must be the exact worker repository at a lowercase SHA-256 digest" >&2
  exit 1
fi
if [[ -n "$worker_broker_ref" ]] && [[ ! "$worker_broker_ref" =~ ^ghcr\.io/fkadusei/pqcscan-credential-broker@sha256:[0-9a-f]{64}$ ]]; then
  echo "PQC_SIGNATURE_TEST_WORKER_BROKER_IMAGE_REF must be the exact worker credential-broker repository at a lowercase SHA-256 digest" >&2
  exit 1
fi
if [[ -n "$controller_ref" ]] && [[ ! "$controller_ref" =~ ^ghcr\.io/fkadusei/pqcscan-controller@sha256:[0-9a-f]{64}$ ]]; then
  echo "PQC_SIGNATURE_TEST_CONTROLLER_IMAGE_REF must be the exact controller repository at a lowercase SHA-256 digest" >&2
  exit 1
fi
if [[ -n "$collector_ref" ]] && [[ ! "$collector_ref" =~ ^ghcr\.io/fkadusei/pqcscan-collector@sha256:[0-9a-f]{64}$ ]]; then
  echo "PQC_SIGNATURE_TEST_COLLECTOR_IMAGE_REF must be the exact collector repository at a lowercase SHA-256 digest" >&2
  exit 1
fi
if [[ -n "$broker_ref" ]] && [[ ! "$broker_ref" =~ ^ghcr\.io/fkadusei/pqcscan-collector-broker@sha256:[0-9a-f]{64}$ ]]; then
  echo "PQC_SIGNATURE_TEST_BROKER_IMAGE_REF must be the exact collector-broker repository at a lowercase SHA-256 digest" >&2
  exit 1
fi
if [[ -z "$worker_ref" && -z "$worker_broker_ref" && -z "$controller_ref" && -z "$collector_ref" && -z "$broker_ref" ]]; then
  echo "set a worker image, a worker plus its credential broker, or all three discovery image references" >&2
  exit 1
fi
if [[ -n "$worker_broker_ref" && -z "$worker_ref" ]]; then
  echo "the worker credential-broker image must be qualified with its worker image" >&2
  exit 1
fi
if [[ -n "$controller_ref" || -n "$collector_ref" || -n "$broker_ref" ]] && \
   [[ -z "$controller_ref" || -z "$collector_ref" || -z "$broker_ref" ]]; then
  echo "controller, collector, and collector-broker image references must be qualified together" >&2
  exit 1
fi

declare -a workload_names=()
declare -a image_refs=()
declare -a policy_names=()
declare -a registry_secret_names=()
if [[ -n "$worker_ref" ]]; then
  workload_names+=("worker")
  image_refs+=("$worker_ref")
  policy_names+=("pqcscan-worker-release-signature")
  registry_secret_names+=("pqcscan-worker-registry")
fi
if [[ -n "$worker_broker_ref" ]]; then
  workload_names+=("worker-credential-broker")
  image_refs+=("$worker_broker_ref")
  policy_names+=("pqcscan-worker-credential-broker-release-signature")
  registry_secret_names+=("pqcscan-worker-registry")
fi
if [[ -n "$controller_ref" ]]; then
  workload_names+=("controller" "collector" "collector-broker")
  image_refs+=("$controller_ref" "$collector_ref" "$broker_ref")
  policy_names+=("pqcscan-controller-release-signature" "pqcscan-collector-release-signature" "pqcscan-collector-broker-release-signature")
  registry_secret_names+=("pqcscan-discovery-registry" "pqcscan-discovery-registry" "pqcscan-discovery-registry")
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
for policy_name in "${policy_names[@]}"; do
  if [[ "$(kubectl get clusterimagepolicy "$policy_name" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" != "True" ]]; then
    echo "$policy_name is not Ready" >&2
    exit 1
  fi
  if [[ "$(kubectl get clusterimagepolicy "$policy_name" -o jsonpath='{.spec.authorities[0].signatureFormat}' 2>/dev/null)" != "bundle" ]]; then
    echo "$policy_name must require the Cosign v3 bundle format" >&2
    exit 1
  fi
  if [[ "$(kubectl get clusterimagepolicy "$policy_name" -o jsonpath='{.spec.authorities[0].attestations[0].predicateType}' 2>/dev/null)" != "https://sigstore.dev/cosign/sign/v1" ]]; then
    echo "$policy_name must require the Cosign signing predicate" >&2
    exit 1
  fi
done

test_namespace="pqcscan-signature-test-$$"
cleanup() {
  kubectl delete namespace "$test_namespace" --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

kubectl create namespace "$test_namespace" >/dev/null
kubectl label namespace "$test_namespace" policy.sigstore.dev/include=true >/dev/null
if [[ -n "$worker_ref" || -n "$worker_broker_ref" ]]; then
  kubectl create secret generic pqcscan-worker-registry \
    --namespace "$test_namespace" \
    --type=kubernetes.io/dockerconfigjson \
    --from-file=.dockerconfigjson="$PQC_SIGNATURE_TEST_DOCKER_CONFIG" >/dev/null
fi
if [[ -n "$controller_ref" ]]; then
  kubectl create secret generic pqcscan-discovery-registry \
    --namespace "$test_namespace" \
    --type=kubernetes.io/dockerconfigjson \
    --from-file=.dockerconfigjson="$PQC_SIGNATURE_TEST_DOCKER_CONFIG" >/dev/null
fi

for index in "${!image_refs[@]}"; do
  workload_name="${workload_names[$index]}"
  image_ref="${image_refs[$index]}"
  registry_secret_name="${registry_secret_names[$index]}"
  pull_secret_overrides="{\"apiVersion\":\"v1\",\"spec\":{\"imagePullSecrets\":[{\"name\":\"$registry_secret_name\"}]}}"
  kubectl run "pqcscan-${workload_name}-signed-positive" \
    --namespace "$test_namespace" \
    --image="$image_ref" \
    --restart=Never \
    --overrides="$pull_secret_overrides" \
    --dry-run=server -o name >/dev/null

  bad_image_ref="${image_ref%@sha256:*}@sha256:0000000000000000000000000000000000000000000000000000000000000001"
  if kubectl run "pqcscan-${workload_name}-missing-digest-negative" \
    --namespace "$test_namespace" \
    --image="$bad_image_ref" \
    --restart=Never \
    --overrides="$pull_secret_overrides" \
    --dry-run=server -o name >/dev/null 2>&1; then
    echo "unavailable $workload_name digest was unexpectedly admitted" >&2
    exit 1
  fi
done

if kubectl run pqcscan-unrelated-negative \
  --namespace "$test_namespace" \
  --image=registry.k8s.io/pause:3.10 \
  --restart=Never \
  --dry-run=server -o name >/dev/null 2>&1; then
  echo "unrelated image repository was unexpectedly admitted" >&2
  exit 1
fi

printf 'Kubernetes signature admission accepted %s signed digest(s) and rejected unavailable digests plus an unrelated repository\n' "${#image_refs[@]}"
