#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repository_root="$(cd -- "$script_dir/.." && pwd -P)"
cd "$repository_root"

for command_name in go; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "error: required command is unavailable: $command_name" >&2
    exit 1
  fi
done

if command -v rg >/dev/null 2>&1; then
  search_lines() { rg -n "$1" "${@:2}"; }
  search_fixed_lines() { rg -n --fixed-strings "$1" "${@:2}"; }
  search_go_sources() { rg -n "$1" --glob '*.go' --glob '!**/*_test.go' cmd internal deploy; }
  list_go_importers() { rg -l "$1" --glob '*.go' cmd internal deploy; }
  search_symbols() { rg -i "$1" "$2"; }
else
  search_lines() { grep -nE "$1" "${@:2}"; }
  search_fixed_lines() { grep -nF "$1" "${@:2}"; }
  search_go_sources() { grep -R -nE --include='*.go' --exclude='*_test.go' "$1" cmd internal deploy; }
  list_go_importers() { grep -R -lE --include='*.go' "$1" cmd internal deploy; }
  search_symbols() { grep -iE "$1" "$2"; }
fi

temporary_root="${TMPDIR:-/tmp}"
work_directory="$(mktemp -d "$temporary_root/pqcscan-directory-profile.XXXXXX")"
cleanup() {
  if [[ -d "$work_directory" && "$work_directory" == "$temporary_root"/pqcscan-directory-profile.* ]]; then
    rm -rf "$work_directory"
  fi
}
trap cleanup EXIT INT TERM

symbol_inspector="$work_directory/go-symbol-list"
GOCACHE="${GOCACHE:-$repository_root/.cache/go-build}" \
  go build -o "$symbol_inspector" ./scripts/helpers/go-symbol-list

readonly -a forbidden_packages=(
  'github.com/Azure/go-ntlmssp'
  'github.com/Azure/go-ntlmssp/internal/md4'
  'golang.org/x/crypto/md4'
)
readonly forbidden_symbols='(^|[./])(md4|ntlm|ntlmssp|gssapi)([./]|$)|DigestMD5|UnauthenticatedBind|NTLMBind'

package_list="$work_directory/packages.txt"
source_hits="$work_directory/source-hits.txt"

if search_lines 'github\.com/go-ldap/ldap/v3|github\.com/Azure/go-ntlmssp' go.mod go.sum >"$source_hits"; then
  echo "error: forbidden LDAP compatibility module remains in the committed module manifests" >&2
  exit 1
fi

GOCACHE="${GOCACHE:-$repository_root/.cache/go-build}" go list -deps -f '{{.ImportPath}}' \
  ./internal/identityprovider/directory ./internal/directorytestflow ./internal/directorylogin >"$package_list"
for package_name in "${forbidden_packages[@]}"; do
  if search_fixed_lines "$package_name" "$package_list" >"$source_hits"; then
    echo "error: forbidden LDAP compatibility package remains in the dependency graph" >&2
    exit 1
  fi
done

if search_go_sources \
  'github\.com/go-ldap/ldap/v3|github\.com/Azure/go-ntlmssp|golang\.org/x/crypto/md4|\.NTLMBind|\.NTLMUnauthenticatedBind|\.NTLMBindWithHash|\.NTLMChallengeBind|\.GSSAPIBind|\.UnauthenticatedBind|\.DigestMD5Bind|\.MD5Bind' \
  >"$source_hits"; then
  echo "error: forbidden directory authentication source path is present" >&2
  exit 1
fi

for importer in $(list_go_importers '"github\.com/example/pqcscan/internal/thirdparty/go-ldap-v3"'); do
  case "$importer" in
    internal/identityprovider/directory/active_directory.go|internal/identityprovider/directory/active_directory_test.go|internal/identityprovider/directory/ldap_transport.go|internal/identityprovider/directory/ldap_transport_test.go|internal/identityprovider/directory/samba_integration_test.go) ;;
    *)
      echo "error: internal LDAP wire fork imported outside the governed directory adapter: $importer" >&2
      exit 1
      ;;
  esac
done

for target in linux/amd64 linux/arm64 windows/amd64 windows/arm64; do
  target_os="${target%/*}"
  target_arch="${target#*/}"
  suffix=''
  if [[ "$target_os" == 'windows' ]]; then
    suffix='.exe'
  fi
  binary="$work_directory/directory-${target_os}-${target_arch}${suffix}"
  GOOS="$target_os" GOARCH="$target_arch" CGO_ENABLED=0 \
    GOCACHE="${GOCACHE:-$repository_root/.cache/go-build}" \
    go test -c -tags=openldap_integration,samba_integration -o "$binary" ./internal/identityprovider/directory
  symbol_list="$work_directory/symbols-${target_os}-${target_arch}.txt"
  if ! "$symbol_inspector" "$binary" >"$symbol_list"; then
    echo "error: could not inspect directory authentication symbols for $target" >&2
    exit 1
  fi
  if search_symbols "$forbidden_symbols" "$symbol_list" >"$source_hits"; then
    echo "error: forbidden directory authentication symbol is linked in $target" >&2
    exit 1
  fi
done

echo 'Directory dependency profile excludes NTLM, MD4, GSSAPI and unauthenticated bind'
