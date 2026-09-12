#!/usr/bin/env bash
set -euo pipefail

readonly image_amd64_digest='sha256:9790814d2b6121f2afa1574be8fb286aea5eb3ef5f062b757948eaa691570aa9'
readonly image_arm64_digest='sha256:9e790e80d36e9fd57df9d49a27e0fe108f775383835f4e8bc1e74e74b9ba2b68'
readonly image_revision='9dd2c3e29383fcd90b4cf32733a8990afa33e39e'
readonly server_name='dc01.pqcscan.test'
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/.." && pwd -P)"
cd "$repo_root"

for command_name in docker openssl go; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "error: required command is unavailable: $command_name" >&2
    exit 1
  fi
done

docker_arch="${PQC_SAMBA_TEST_ARCH:-$(docker info --format '{{.Architecture}}')}"
case "$docker_arch" in
  x86_64|amd64) go_arch='amd64'; image_digest="$image_amd64_digest" ;;
  aarch64|arm64) go_arch='arm64'; image_digest="$image_arm64_digest" ;;
  *)
    echo "error: unsupported Docker architecture: $docker_arch" >&2
    exit 1
    ;;
esac
docker_platform="linux/$go_arch"
image="docker.io/smblds/smblds@$image_digest"

temp_root="${TMPDIR:-/tmp}"
work_dir="$(mktemp -d "$temp_root/pqcscan-samba-ad.XXXXXX")"
container_name="pqcscan-samba-ad-${RANDOM}-$$"
network_name="pqcscan-samba-ad-net-${RANDOM}-$$"
container_id=''
network_id=''
container_address=''
cleanup() {
  if [[ -n "$container_id" ]]; then
    docker rm -f "$container_id" >/dev/null 2>&1 || true
  fi
  if [[ -n "$network_id" ]]; then
    docker network rm "$network_id" >/dev/null 2>&1 || true
  fi
  if [[ -d "$work_dir" && "$work_dir" == "$temp_root"/pqcscan-samba-ad.* ]]; then
    find "$work_dir" -type f -exec chmod u+w {} + 2>/dev/null || true
    rm -rf "$work_dir"
  fi
}
trap cleanup EXIT INT TERM
umask 077

admin_password_file="$work_dir/admin-password"
service_password_file="$work_dir/service-password"
user_password_file="$work_dir/user-password"
tls_dir="$work_dir/server-tls"
ca_key="$work_dir/ca.key"
ca_cert="$tls_dir/ca.pem"
server_key="$tls_dir/key.pem"
server_csr="$work_dir/server.csr"
server_cert="$tls_dir/cert.pem"
server_ext="$work_dir/server.ext"
wrong_ca_key="$work_dir/wrong-ca.key"
wrong_ca_cert="$work_dir/wrong-ca.pem"
test_binary="$work_dir/pqcscan-samba-directory.test"
mkdir -m 0700 "$tls_dir"

for password_file in "$admin_password_file" "$service_password_file" "$user_password_file"; do
  random_suffix="$(openssl rand -hex 24)"
  printf 'Aa1!%s' "$random_suffix" > "$password_file"
  unset random_suffix
done

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$ca_key" >/dev/null 2>&1
openssl req -new -x509 -sha384 -key "$ca_key" -days 2 \
  -subj '/CN=PQCScan Samba Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -out "$ca_cert" >/dev/null 2>&1
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$server_key" >/dev/null 2>&1
openssl req -new -sha384 -key "$server_key" -subj "/CN=$server_name" -out "$server_csr" >/dev/null 2>&1
printf '%s\n' \
  'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature,keyAgreement' \
  'extendedKeyUsage=serverAuth' \
  "subjectAltName=DNS:$server_name" > "$server_ext"
openssl x509 -req -sha384 -in "$server_csr" -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
  -days 2 -extfile "$server_ext" -out "$server_cert" >/dev/null 2>&1
rm -f "$ca_key" "$server_csr" "$server_ext" "$ca_cert.srl"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$wrong_ca_key" >/dev/null 2>&1
openssl req -new -x509 -sha384 -key "$wrong_ca_key" -days 2 \
  -subj '/CN=PQCScan Untrusted Samba Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -out "$wrong_ca_cert" >/dev/null 2>&1
rm -f "$wrong_ca_key"

if ! openssl verify -CAfile "$ca_cert" "$server_cert" >/dev/null 2>&1 || \
  ! openssl x509 -in "$server_cert" -noout -checkhost "$server_name" >/dev/null 2>&1; then
  echo 'error: generated Samba test certificate is invalid' >&2
  exit 1
fi

resolved_digest="$(docker image inspect "$image" --format '{{index .RepoDigests 0}}' 2>/dev/null || true)"
if [[ "$resolved_digest" != *"@$image_digest" ]]; then
  docker pull "$image" >/dev/null
fi
actual_revision="$(docker image inspect "$image" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')"
if [[ "$actual_revision" != "$image_revision" ]]; then
  echo 'error: pinned Samba compatibility image revision does not match the reviewed source revision' >&2
  exit 1
fi

network_id="$(docker network create --driver bridge --internal "$network_name")"
if [[ "$(docker network inspect "$network_id" --format '{{.Internal}}')" != 'true' ]]; then
  echo 'error: disposable Samba network is not internal' >&2
  exit 1
fi

chmod 0444 "$admin_password_file" "$service_password_file" "$user_password_file" "$ca_cert" "$server_cert" "$wrong_ca_cert"
chmod 0600 "$server_key"
container_id="$(docker run --detach --platform "$docker_platform" --name "$container_name" --hostname "$server_name" --network "$network_id" --network-alias "$server_name" \
  --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
  --security-opt no-new-privileges:true --pids-limit 256 --memory 768m --cpus 2 \
  --env 'REALM=PQCSCAN.TEST' --env 'DOMAIN=PQCSCAN' --env 'INSECURE_LDAP=false' \
  --mount "type=bind,source=$repo_root/scripts/fixtures/samba-test-entrypoint.sh,target=/run/pqcscan/start-samba,readonly" \
  --mount "type=bind,source=$admin_password_file,target=/run/pqcscan/admin-password,readonly" \
  --mount "type=bind,source=$service_password_file,target=/run/pqcscan/service-password,readonly" \
  --mount "type=bind,source=$user_password_file,target=/run/pqcscan/user-password,readonly" \
  --mount "type=bind,source=$tls_dir,target=/run/pqcscan/source-tls,readonly" \
  --entrypoint /run/pqcscan/start-samba "$image")"
container_address="$(docker inspect "$container_id" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
if [[ ! "$container_address" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo 'error: disposable Samba container has no bounded internal IPv4 address' >&2
  exit 1
fi

if docker inspect "$container_id" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -Eq '^(ADMINPASS|.*PASSWORD)='; then
  echo 'error: disposable Samba container configuration retained a password value' >&2
  exit 1
fi

ready='false'
for _ in $(seq 1 120); do
  if [[ "$(docker inspect "$container_id" --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}')" == 'healthy' ]]; then
    ready='true'
    break
  fi
  sleep 1
done
if [[ "$ready" != 'true' ]]; then
  echo 'error: disposable Samba directory did not become ready' >&2
  docker inspect "$container_id" --format '{{.State.Status}} exit={{.State.ExitCode}} error={{.State.Error}}{{if .State.Health}}{{range .State.Health.Log}} health-exit={{.ExitCode}}{{end}}{{end}}' >&2 || true
  exit 1
fi

docker exec "$container_id" /bin/sh -c 'samba-tool user create pqcscan-service "$(cat /run/pqcscan/service-password)" >/dev/null'
docker exec "$container_id" /bin/sh -c 'samba-tool user create alice "$(cat /run/pqcscan/user-password)" >/dev/null'
docker exec "$container_id" samba-tool group add portfolio-viewers >/dev/null
docker exec "$container_id" samba-tool group add crypto-reviewers >/dev/null
docker exec "$container_id" samba-tool group add security-analysts >/dev/null
docker exec "$container_id" samba-tool group addmembers crypto-reviewers alice >/dev/null
docker exec "$container_id" samba-tool group addmembers security-analysts crypto-reviewers >/dev/null
docker exec "$container_id" samba-tool group addmembers portfolio-viewers alice >/dev/null

GOCACHE="${GOCACHE:-$(pwd)/.cache/go-build}" \
  go test -race -count=1 ./internal/identityprovider/directory
GOOS=linux GOARCH="$go_arch" CGO_ENABLED=0 GOCACHE="${GOCACHE:-$(pwd)/.cache/go-build}" \
  go test -c -tags=samba_integration -o "$test_binary" ./internal/identityprovider/directory
chmod 0555 "$test_binary"

run_client_test() {
  local test_pattern="$1"
  local outage="${2:-false}"
  docker run --rm --platform "$docker_platform" --network "$network_id" --read-only --user 1001 \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 64 --memory 128m --cpus 1 \
    --tmpfs '/tmp:rw,noexec,nosuid,nodev,size=8m' \
    --env 'PQC_SAMBA_LDAPS_PORT=636' \
    --env "PQC_SAMBA_DIAL_HOST=$container_address" \
    --env 'PQC_SAMBA_CA_FILE=/run/pqcscan/ca.pem' \
    --env 'PQC_SAMBA_WRONG_CA_FILE=/run/pqcscan/wrong-ca.pem' \
    --env 'PQC_SAMBA_SERVICE_PASSWORD_FILE=/run/pqcscan/service-password' \
    --env "PQC_SAMBA_EXPECT_OUTAGE=$outage" \
    --mount "type=bind,source=$test_binary,target=/run/pqcscan/directory.test,readonly" \
    --mount "type=bind,source=$ca_cert,target=/run/pqcscan/ca.pem,readonly" \
    --mount "type=bind,source=$wrong_ca_cert,target=/run/pqcscan/wrong-ca.pem,readonly" \
    --mount "type=bind,source=$service_password_file,target=/run/pqcscan/service-password,readonly" \
    --entrypoint /run/pqcscan/directory.test "$image" -test.v -test.run "$test_pattern"
}

tls_ready='false'
for _ in $(seq 1 120); do
  if run_client_test '^TestSambaADBinaryIdentifiersUPNAndNestedGroups$' >/dev/null 2>&1; then
    tls_ready='true'
    break
  fi
  sleep 1
done
if [[ "$tls_ready" != 'true' ]]; then
  echo 'error: Samba LDAPS service did not become ready with exact CA/name and service identity' >&2
  run_client_test '^TestSambaADBinaryIdentifiersUPNAndNestedGroups$' || true
  exit 1
fi
if grep -Il -- 'PRIVATE KEY' "$ca_cert" "$server_cert" "$wrong_ca_cert" | grep -q .; then
  echo 'error: public Samba client trust material contains a private key' >&2
  exit 1
fi

if docker run --rm --platform "$docker_platform" --network "$network_id" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --entrypoint /bin/sh "$image" -c 'timeout 3 nc -z 1.1.1.1 443' >/dev/null 2>&1; then
  echo 'error: disposable Samba network unexpectedly has external egress' >&2
  exit 1
fi

run_client_test '^TestSambaAD(BinaryIdentifiersUPNAndNestedGroups|CompatibilityTrustAndOutageClose)$'
docker stop --time 3 "$container_id" >/dev/null
run_client_test '^TestSambaADCompatibilityTrustAndOutageClose$' true

echo 'Disposable Samba AD-compatible binary identifier and nested-group qualification passed'
