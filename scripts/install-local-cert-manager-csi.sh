#!/bin/sh
set -eu

cert_manager_version="v1.20.3"
cert_manager_chart_sha256="ef5d707f5afbb2c3ce9892f5ff3fca0dec6864db8830a1c454b3d4822c485843"
csi_driver_version="v0.16.0"
csi_driver_chart_sha256="22e7d4fc5204e66ab8721ec552d814d48ab26935461647047e0c4f706b078a4d"
helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"

if [ ! -x "$helm_binary" ]; then printf 'pinned Helm is missing; run make install-helm first\n' >&2; exit 1; fi
context="$(kubectl config current-context)"
if [ "$context" != "docker-desktop" ]; then printf 'refusing certificate-provider development install on Kubernetes context %s\n' "$context" >&2; exit 1; fi

temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT HUP INT TERM
export HELM_CONFIG_HOME="$PWD/.cache/helm/config" HELM_CACHE_HOME="$PWD/.cache/helm/cache" HELM_DATA_HOME="$PWD/.cache/helm/data"
"$helm_binary" pull oci://quay.io/jetstack/charts/cert-manager --version "$cert_manager_version" --destination "$temporary" >/dev/null
"$helm_binary" repo add jetstack https://charts.jetstack.io --force-update >/dev/null
"$helm_binary" pull jetstack/cert-manager-csi-driver --version "$csi_driver_version" --destination "$temporary"

verify_sha256() {
  file="$1"; expected="$2"
  if command -v sha256sum >/dev/null 2>&1; then actual="$(sha256sum "$file" | awk '{print $1}')"; else actual="$(shasum -a 256 "$file" | awk '{print $1}')"; fi
  if [ "$actual" != "$expected" ]; then printf 'chart checksum mismatch for %s\n' "$file" >&2; exit 1; fi
}
cert_manager_chart="$temporary/cert-manager-${cert_manager_version}.tgz"
csi_driver_chart="$temporary/cert-manager-csi-driver-${csi_driver_version}.tgz"
verify_sha256 "$cert_manager_chart" "$cert_manager_chart_sha256"
verify_sha256 "$csi_driver_chart" "$csi_driver_chart_sha256"

"$helm_binary" upgrade --install cert-manager "$cert_manager_chart" --namespace cert-manager --create-namespace --atomic --wait --timeout 5m --set crds.enabled=true --set disableAutoApproval=true --set prometheus.enabled=false
"$helm_binary" upgrade --install cert-manager-csi-driver "$csi_driver_chart" --namespace cert-manager --atomic --wait --timeout 5m \
  --set app.driver.useTokenRequest=true \
  --set-json 'tolerations=[{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}]'
kubectl wait --namespace cert-manager --for=condition=Available deployment --selector=app.kubernetes.io/instance=cert-manager --timeout=180s
kubectl get csidriver csi.cert-manager.io
