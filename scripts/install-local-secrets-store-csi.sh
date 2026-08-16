#!/bin/sh
set -eu

chart_version="1.6.0"
chart_sha256="63a35e803d78a07df990411fc2df66d1f9426ed4508cc5794b5b4f125bb50744"
chart_url="https://kubernetes-sigs.github.io/secrets-store-csi-driver/charts/secrets-store-csi-driver-${chart_version}.tgz"
helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"

if [ ! -x "$helm_binary" ]; then
  printf 'pinned Helm is missing; run make install-helm first\n' >&2
  exit 1
fi

context="$(kubectl config current-context)"
if [ "$context" != "docker-desktop" ]; then
  printf 'refusing CSI development install on Kubernetes context %s\n' "$context" >&2
  exit 1
fi

temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT HUP INT TERM
archive="$temporary/secrets-store-csi-driver-${chart_version}.tgz"

curl --proto '=https' --tlsv1.2 --fail --silent --show-error "$chart_url" --output "$archive"
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$archive" | awk '{print $1}')"
else
  actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
fi
if [ "$actual" != "$chart_sha256" ]; then
  printf 'Secrets Store CSI chart checksum mismatch\n' >&2
  exit 1
fi

export HELM_CONFIG_HOME="$PWD/.cache/helm/config"
export HELM_CACHE_HOME="$PWD/.cache/helm/cache"
export HELM_DATA_HOME="$PWD/.cache/helm/data"

"$helm_binary" upgrade --install csi-secrets-store "$archive" \
  --namespace kube-system \
  --atomic \
  --wait \
  --timeout 5m \
  --set linux.enabled=true \
  --set windows.enabled=false \
  --set rbac.install=true \
  --set syncSecret.enabled=false \
  --set enableSecretRotation=true \
  --set rotationPollInterval=30s \
  --set providerHealthCheck=false \
  --set-json 'tokenRequests=[]'

kubectl wait --namespace kube-system --for=condition=Ready pod \
  --selector=app=secrets-store-csi-driver --timeout=180s
kubectl get csidriver secrets-store.csi.k8s.io
kubectl get crd secretproviderclasses.secrets-store.csi.x-k8s.io \
  secretproviderclasspodstatuses.secrets-store.csi.x-k8s.io
