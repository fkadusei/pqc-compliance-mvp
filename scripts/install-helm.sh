#!/bin/sh
set -eu

version="v3.21.4"
os="$(go env GOOS)"
arch="$(go env GOARCH)"
platform="${os}-${arch}"
archive="helm-${version}-${platform}.tar.gz"
destination=".cache/tools/helm-${version}/${platform}"

case "$platform" in
  linux-amd64) checksum="61f88ab166748cb19604d7884cb100ae9ccb13804ddeb98e08af167eacbb6a14" ;;
  linux-arm64) checksum="b54c04b4e0b2540bbdc08c17a121dab70e9a2ed0de5705528fec68a5fd3b85a7" ;;
  darwin-amd64) checksum="9173d05edf9592c6be1d0412ffafd935448dfc7a63c2bc732b8c67e55503e8a8" ;;
  darwin-arm64) checksum="6e0bf5eb6daafc2b1ec34bb5ba04ef103f3afc16192fb19805c2924d7ea1033f" ;;
  *)
    printf 'unsupported Helm installer platform: %s\n' "$platform" >&2
    exit 1
    ;;
esac

if [ -x "$destination/helm" ] && [ "$("$destination/helm" version --short)" = "${version}+g813176c" ]; then
  exit 0
fi

temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT HUP INT TERM

curl --proto '=https' --tlsv1.2 --fail --silent --show-error \
  "https://get.helm.sh/${archive}" \
  --output "$temporary/$archive"

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$temporary/$archive" | awk '{print $1}')"
else
  actual="$(shasum -a 256 "$temporary/$archive" | awk '{print $1}')"
fi

if [ "$actual" != "$checksum" ]; then
  printf 'Helm archive checksum mismatch for %s\n' "$platform" >&2
  exit 1
fi

tar -xzf "$temporary/$archive" -C "$temporary" "$platform/helm"
mkdir -p "$destination"
install -m 0755 "$temporary/$platform/helm" "$destination/helm"
"$destination/helm" version --short
