#!/bin/sh
set -eu

approver_version="v0.27.0"
approver_chart_sha256="2bdcda62fe695559e340d11bc39530f19951cc625f2fdc749e20e2f71b3736aa"
helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"

if [ ! -x "$helm_binary" ]; then printf 'pinned Helm is missing; run make install-helm first\n' >&2; exit 1; fi
context="$(kubectl config current-context)"
if [ "$context" != "docker-desktop" ]; then printf 'refusing approver-policy development install on Kubernetes context %s\n' "$context" >&2; exit 1; fi

temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT HUP INT TERM
export HELM_CONFIG_HOME="$PWD/.cache/helm/config" HELM_CACHE_HOME="$PWD/.cache/helm/cache" HELM_DATA_HOME="$PWD/.cache/helm/data"
"$helm_binary" pull oci://quay.io/jetstack/charts/cert-manager-approver-policy --version "$approver_version" --destination "$temporary" >/dev/null
chart="$temporary/cert-manager-approver-policy-${approver_version}.tgz"
if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "$chart" | awk '{print $1}')"; else actual="$(shasum -a 256 "$chart" | awk '{print $1}')"; fi
if [ "$actual" != "$approver_chart_sha256" ]; then printf 'approver-policy chart checksum mismatch\n' >&2; exit 1; fi

"$helm_binary" upgrade --install cert-manager-approver-policy "$chart" \
  --namespace cert-manager --atomic --wait --timeout 5m \
  --set replicaCount=2 \
  --set crds.enabled=true \
  --set crds.keep=true \
  --set app.logFormat=json \
  --set app.logLevel=1 \
  --set 'app.approveSignerNames[0]=issuers.cert-manager.io/*' \
  --set 'app.approveSignerNames[1]=clusterissuers.cert-manager.io/*' \
  --set app.metrics.service.enabled=false \
  --set app.metrics.service.servicemonitor.enabled=false \
  --set podDisruptionBudget.enabled=true \
  --set podDisruptionBudget.minAvailable=1 \
  --set-json 'topologySpreadConstraints=[{"maxSkew":1,"topologyKey":"kubernetes.io/hostname","whenUnsatisfiable":"ScheduleAnyway","labelSelector":{"matchLabels":{"app.kubernetes.io/name":"cert-manager-approver-policy","app.kubernetes.io/instance":"cert-manager-approver-policy"}}}]'

kubectl wait --namespace cert-manager --for=condition=Available deployment/cert-manager-approver-policy --timeout=180s
kubectl get crd certificaterequestpolicies.policy.cert-manager.io >/dev/null
