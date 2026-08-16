#!/bin/sh
set -eu

helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"

if [ "$(kubectl config current-context)" != "docker-desktop" ]; then
  printf 'live CSI test requires docker-desktop context\n' >&2
  exit 1
fi
if [ ! -x "$helm_binary" ]; then
  printf 'pinned Helm is missing\n' >&2
  exit 1
fi

export HELM_CONFIG_HOME="$PWD/.cache/helm/config"
export HELM_CACHE_HOME="$PWD/.cache/helm/cache"
export HELM_DATA_HOME="$PWD/.cache/helm/data"

status="$($helm_binary status csi-secrets-store --namespace kube-system --output json)"
printf '%s' "$status" | jq -e '.info.status == "deployed"' >/dev/null

values="$($helm_binary get values csi-secrets-store --namespace kube-system --output json)"
printf '%s' "$values" | jq -e '
  .linux.enabled == true and
  .windows.enabled == false and
  .rbac.install == true and
  .syncSecret.enabled == false and
  .enableSecretRotation == true and
  .rotationPollInterval == "30s" and
  .providerHealthCheck == false and
  .tokenRequests == []
' >/dev/null

kubectl wait --namespace kube-system --for=condition=Ready pod \
  --selector=app=secrets-store-csi-driver --timeout=180s
kubectl get daemonset csi-secrets-store-secrets-store-csi-driver --namespace kube-system \
  -o json | jq -e '
    .metadata.labels["app.kubernetes.io/version"] == "1.6.0" and
    .status.desiredNumberScheduled == 3 and
    .status.numberReady == .status.desiredNumberScheduled
  ' >/dev/null
kubectl get csidriver secrets-store.csi.k8s.io >/dev/null
kubectl get crd secretproviderclasses.secrets-store.csi.x-k8s.io >/dev/null
kubectl get crd secretproviderclasspodstatuses.secrets-store.csi.x-k8s.io >/dev/null

if kubectl get clusterrole secretprovidersyncing-role >/dev/null 2>&1; then
  printf 'unexpected Kubernetes Secret synchronization RBAC is installed\n' >&2
  exit 1
fi

printf 'Secrets Store CSI Driver 1.6.0 is locally installed with mounted-file rotation and Secret sync disabled.\n'
