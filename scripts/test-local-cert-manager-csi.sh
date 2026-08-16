#!/bin/sh
set -eu

helm_version="v3.21.4"
platform="$(go env GOOS)-$(go env GOARCH)"
helm_binary=".cache/tools/helm-${helm_version}/${platform}/helm"
context="$(kubectl config current-context)"
if [ "$context" != "docker-desktop" ]; then printf 'refusing certificate-provider verification on Kubernetes context %s\n' "$context" >&2; exit 1; fi
export HELM_CONFIG_HOME="$PWD/.cache/helm/config" HELM_CACHE_HOME="$PWD/.cache/helm/cache" HELM_DATA_HOME="$PWD/.cache/helm/data"

test "$("$helm_binary" status cert-manager -n cert-manager -o json | jq -r '.info.status')" = "deployed"
test "$("$helm_binary" status cert-manager-csi-driver -n cert-manager -o json | jq -r '.info.status')" = "deployed"
test "$("$helm_binary" get values cert-manager -n cert-manager -o json | jq -r '.disableAutoApproval')" = "true"
test "$("$helm_binary" get metadata cert-manager -n cert-manager -o json | jq -r '.version')" = "v1.20.3"
test "$("$helm_binary" get metadata cert-manager-csi-driver -n cert-manager -o json | jq -r '.version')" = "v0.16.0"
test "$("$helm_binary" get values cert-manager-csi-driver -n cert-manager -o json | jq -r '.app.driver.useTokenRequest')" = "true"
kubectl get csidriver csi.cert-manager.io >/dev/null
kubectl -n cert-manager get daemonset cert-manager-csi-driver -o json | jq -e 'any(.spec.template.spec.containers[].args[]?; . == "--use-token-request=true")' >/dev/null
kubectl get csidriver csi.cert-manager.io -o json | jq -e '.spec.tokenRequests == [{"audience":"","expirationSeconds":3600}]' >/dev/null
nodes="$(kubectl get nodes --no-headers | wc -l | tr -d ' ')"
registered="$(kubectl get csinode -o json | jq '[.items[] | select(any(.spec.drivers[]?; .name == "csi.cert-manager.io"))] | length')"
test "$registered" = "$nodes"
if kubectl get issuer,clusterissuer,certificate,certificaterequest -A -o name 2>/dev/null | grep -q .; then printf 'unexpected issuer or certificate material exists in the closed provider-only profile\n' >&2; exit 1; fi
printf 'cert-manager v1.20.3 and CSI driver v0.16.0 are locally installed with automatic approval disabled, mounting-Pod token requests enabled, and no issuer or certificate material.\n'
