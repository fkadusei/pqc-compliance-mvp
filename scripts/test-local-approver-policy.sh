#!/bin/sh
set -eu

helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"
context="$(kubectl config current-context)"
if [ "$context" != "docker-desktop" ]; then printf 'refusing approver-policy verification on Kubernetes context %s\n' "$context" >&2; exit 1; fi
export HELM_CONFIG_HOME="$PWD/.cache/helm/config" HELM_CACHE_HOME="$PWD/.cache/helm/cache" HELM_DATA_HOME="$PWD/.cache/helm/data"

test "$("$helm_binary" status cert-manager-approver-policy -n cert-manager -o json | jq -r '.info.status')" = "deployed"
test "$("$helm_binary" get metadata cert-manager-approver-policy -n cert-manager -o json | jq -r '.version')" = "v0.27.0"
values="$("$helm_binary" get values cert-manager-approver-policy -n cert-manager -o json)"
test "$(printf '%s' "$values" | jq -r '.replicaCount')" = "2"
test "$(printf '%s' "$values" | jq -c '.app.approveSignerNames')" = '["issuers.cert-manager.io/*","clusterissuers.cert-manager.io/*"]'
test "$(printf '%s' "$values" | jq -r '.app.metrics.service.enabled')" = "false"
test "$(printf '%s' "$values" | jq -r '.podDisruptionBudget.minAvailable')" = "1"
kubectl -n cert-manager wait --for=condition=Available deployment/cert-manager-approver-policy --timeout=60s >/dev/null
test "$(kubectl -n cert-manager get deployment cert-manager-approver-policy -o json | jq -r '.status.readyReplicas')" = "2"
kubectl get crd certificaterequestpolicies.policy.cert-manager.io >/dev/null
if kubectl get certificaterequestpolicy -o json | jq -e '.items[]? | select(.spec.selector.issuerRef == {})' >/dev/null; then
  printf 'an unbounded all-issuer CertificateRequestPolicy exists\n' >&2
  exit 1
fi
printf 'approver-policy v0.27.0 is locally installed with two replicas and exact cert-manager signer authority.\n'
