#!/usr/bin/env bash
set -euo pipefail

readonly image='docker.io/bitnamilegacy/openldap@sha256:966fd39ed25813890e9bd57dac56def163bbcfe64967e0bae59ab018d505bd93'
readonly server_name='openldap.pqcscan.test'
readonly base_dn='dc=pqcscan,dc=test'
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/.." && pwd -P)"
cd "$repo_root"

for command_name in docker openssl go; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "error: required command is unavailable: $command_name" >&2
    exit 1
  fi
done

temp_root="${TMPDIR:-/tmp}"
work_dir="$(mktemp -d "$temp_root/pqcscan-openldap.XXXXXX")"
container_name="pqcscan-openldap-${RANDOM}-$$"
network_name="pqcscan-openldap-net-${RANDOM}-$$"
container_id=''
network_id=''
cleanup() {
  if [[ -n "$container_id" ]]; then
    docker rm -f "$container_id" >/dev/null 2>&1 || true
  fi
  if [[ -n "$network_id" ]]; then
    docker network rm "$network_id" >/dev/null 2>&1 || true
  fi
  if [[ -d "$work_dir" && "$work_dir" == "$temp_root"/pqcscan-openldap.* ]]; then
    find "$work_dir" -type f -exec chmod u+w {} + 2>/dev/null || true
    rm -rf "$work_dir"
  fi
}
trap cleanup EXIT INT TERM
umask 077

ca_key="$work_dir/ca.key"
ca_cert="$work_dir/ca.crt"
wrong_ca_key="$work_dir/wrong-ca.key"
wrong_ca_cert="$work_dir/wrong-ca.crt"
server_key="$work_dir/server.key"
server_csr="$work_dir/server.csr"
server_cert="$work_dir/server.crt"
server_ext="$work_dir/server.ext"
test_binary="$work_dir/pqcscan-directory.test"
flow_test_binary="$work_dir/pqcscan-directory-flow.test"
login_test_binary="$work_dir/pqcscan-directory-login.test"
admin_password_file="$work_dir/admin-password"
service_password_file="$work_dir/service-password"
user_password_file="$work_dir/user-password"
ldif_dir="$work_dir/ldifs"
mkdir -m 0700 "$ldif_dir"

openssl rand -base64 36 | tr -d '\n' >"$admin_password_file"
openssl rand -base64 36 | tr -d '\n' >"$service_password_file"
openssl rand -base64 36 | tr -d '\n' >"$user_password_file"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$ca_key" >/dev/null 2>&1
openssl req -new -x509 -sha384 -key "$ca_key" -days 2 \
  -subj '/CN=PQCScan OpenLDAP Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -out "$ca_cert" >/dev/null 2>&1
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$wrong_ca_key" >/dev/null 2>&1
openssl req -new -x509 -sha384 -key "$wrong_ca_key" -days 2 \
  -subj '/CN=PQCScan Untrusted Test CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -out "$wrong_ca_cert" >/dev/null 2>&1
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$server_key" >/dev/null 2>&1
openssl req -new -sha384 -key "$server_key" -subj "/CN=$server_name" -out "$server_csr" >/dev/null 2>&1
printf '%s\n' \
  'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature,keyAgreement' \
  'extendedKeyUsage=serverAuth' \
  "subjectAltName=DNS:$server_name" >"$server_ext"
openssl x509 -req -sha384 -in "$server_csr" -CA "$ca_cert" -CAkey "$ca_key" -CAcreateserial \
  -days 2 -extfile "$server_ext" -out "$server_cert" >/dev/null 2>&1

service_hash="$(docker run --rm --network none --read-only --user 1001 --security-opt no-new-privileges:true \
  --mount "type=bind,source=$service_password_file,target=/run/pqcscan-password,readonly" \
  --entrypoint /opt/bitnami/openldap/sbin/slappasswd "$image" -h '{CRYPT}' -c '$6$%.16s' -T /run/pqcscan-password)"
user_hash="$(docker run --rm --network none --read-only --user 1001 --security-opt no-new-privileges:true \
  --mount "type=bind,source=$user_password_file,target=/run/pqcscan-password,readonly" \
  --entrypoint /opt/bitnami/openldap/sbin/slappasswd "$image" -h '{CRYPT}' -c '$6$%.16s' -T /run/pqcscan-password)"

printf '%s\n' \
  "dn: $base_dn" \
  'objectClass: top' \
  'objectClass: domain' \
  'dc: pqcscan' \
  '' \
  "dn: ou=people,$base_dn" \
  'objectClass: top' \
  'objectClass: organizationalUnit' \
  'ou: people' \
  '' \
  "dn: ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: organizationalUnit' \
  'ou: groups' \
  '' \
  "dn: uid=pqcscan-service,ou=people,$base_dn" \
  'objectClass: top' \
  'objectClass: person' \
  'objectClass: organizationalPerson' \
  'objectClass: inetOrgPerson' \
  'cn: PQCScan Service' \
  'sn: Service' \
  'uid: pqcscan-service' \
  "userPassword: $service_hash" \
  '' \
  "dn: uid=alice,ou=people,$base_dn" \
  'objectClass: top' \
  'objectClass: person' \
  'objectClass: organizationalPerson' \
  'objectClass: inetOrgPerson' \
  'cn: Alice Example' \
  'sn: Example' \
  'uid: alice' \
  "userPassword: $user_hash" \
  '' \
  "dn: uid=bob,ou=people,$base_dn" \
  'objectClass: top' \
  'objectClass: person' \
  'objectClass: organizationalPerson' \
  'objectClass: inetOrgPerson' \
  'cn: Bob Example' \
  'sn: Example' \
  'uid: bob' \
  "userPassword: $user_hash" \
  '' \
  "dn: uid=duplicate-one,ou=people,$base_dn" \
  'objectClass: top' \
  'objectClass: person' \
  'objectClass: organizationalPerson' \
  'objectClass: inetOrgPerson' \
  'cn: Duplicate One' \
  'sn: One' \
  'uid: duplicate' \
  "userPassword: $user_hash" \
  '' \
  "dn: uid=duplicate-two,ou=people,$base_dn" \
  'objectClass: top' \
  'objectClass: person' \
  'objectClass: organizationalPerson' \
  'objectClass: inetOrgPerson' \
  'cn: Duplicate Two' \
  'sn: Two' \
  'uid: duplicate' \
  "userPassword: $user_hash" \
  '' \
  "dn: cn=portfolio-viewers,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: portfolio-viewers' \
  "uniqueMember: uid=alice,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-01,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-01' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-02,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-02' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-03,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-03' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-04,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-04' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-05,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-05' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-06,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-06' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-07,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-07' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-08,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-08' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' \
  "dn: cn=bounded-group-09,ou=groups,$base_dn" \
  'objectClass: top' \
  'objectClass: groupOfUniqueNames' \
  'cn: bounded-group-09' \
  "uniqueMember: uid=bob,ou=people,$base_dn" \
  '' >"$ldif_dir/01-directory.ldif"
unset service_hash user_hash

# The host directory remains 0700. The four mounted files are temporarily
# world-readable only inside the single-purpose container namespace because the
# image runs as UID 1001. The CA signing keys are never mounted.
chmod 0444 "$ca_cert" "$wrong_ca_cert" "$server_cert" "$server_key" "$admin_password_file" \
  "$service_password_file" "$user_password_file" "$ldif_dir/01-directory.ldif"

network_id="$(docker network create --driver bridge --internal "$network_name")"
if [[ "$(docker network inspect "$network_id" --format '{{.Internal}}')" != 'true' ]]; then
  echo 'error: disposable OpenLDAP network is not internal' >&2
  exit 1
fi
container_id="$(docker run --detach --name "$container_name" --hostname "$server_name" --network "$network_id" \
  --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true --pids-limit 128 --memory 256m --cpus 1 \
  --tmpfs '/tmp:rw,noexec,nosuid,nodev,size=16m' \
  --env "LDAP_ROOT=$base_dn" \
  --env 'LDAP_ADMIN_USERNAME=admin' \
  --env 'LDAP_ADMIN_PASSWORD_FILE=/run/pqcscan/admin-password' \
  --env 'LDAP_CUSTOM_LDIF_DIR=/ldifs' \
  --env 'LDAP_ALLOW_ANON_BINDING=no' \
  --env 'LDAP_ENABLE_TLS=yes' \
  --env 'LDAP_REQUIRE_TLS=yes' \
  --env 'LDAP_TLS_VERIFY_CLIENT=never' \
  --env 'LDAP_TLS_CERT_FILE=/run/pqcscan/server.crt' \
  --env 'LDAP_TLS_KEY_FILE=/run/pqcscan/server.key' \
  --env 'LDAP_TLS_CA_FILE=/run/pqcscan/ca.crt' \
  --env 'LDAP_LOGLEVEL=0' \
  --mount "type=bind,source=$admin_password_file,target=/run/pqcscan/admin-password,readonly" \
  --mount "type=bind,source=$server_cert,target=/run/pqcscan/server.crt,readonly" \
  --mount "type=bind,source=$server_key,target=/run/pqcscan/server.key,readonly" \
  --mount "type=bind,source=$ca_cert,target=/run/pqcscan/ca.crt,readonly" \
  --mount "type=bind,source=$ldif_dir,target=/ldifs,readonly" \
  "$image")"

ready='false'
for _ in $(seq 1 60); do
  if docker exec \
    --env 'LDAPTLS_CACERT=/run/pqcscan/ca.crt' \
    "$container_id" /opt/bitnami/openldap/bin/ldapsearch -LLL -x \
      -H "ldaps://$server_name:1636" -D "cn=admin,$base_dn" -y /run/pqcscan/admin-password \
      -b "$base_dn" -s base '(objectClass=*)' dn >/dev/null 2>&1; then
    ready='true'
    break
  fi
  sleep 1
done
if [[ "$ready" != 'true' ]]; then
  echo 'error: disposable OpenLDAP did not become ready' >&2
  docker logs --tail 80 "$container_id" >&2 || true
  exit 1
fi

docker_arch="$(docker info --format '{{.Architecture}}')"
case "$docker_arch" in
  x86_64) go_arch='amd64' ;;
  aarch64) go_arch='arm64' ;;
  *)
    echo "error: unsupported Docker architecture: $docker_arch" >&2
    exit 1
    ;;
esac

GOCACHE="${GOCACHE:-$(pwd)/.cache/go-build}" \
  go test -race -count=1 ./internal/identityprovider/directory
GOOS=linux GOARCH="$go_arch" CGO_ENABLED=0 GOCACHE="${GOCACHE:-$(pwd)/.cache/go-build}" \
  go test -c -tags=openldap_integration -o "$test_binary" ./internal/identityprovider/directory
GOOS=linux GOARCH="$go_arch" CGO_ENABLED=0 GOCACHE="${GOCACHE:-$(pwd)/.cache/go-build}" \
  go test -c -tags=openldap_integration -o "$flow_test_binary" ./internal/directorytestflow
GOOS=linux GOARCH="$go_arch" CGO_ENABLED=0 GOCACHE="${GOCACHE:-$(pwd)/.cache/go-build}" \
  go test -c -tags=openldap_integration -o "$login_test_binary" ./internal/directorylogin
chmod 0555 "$test_binary" "$flow_test_binary" "$login_test_binary"

run_client_test() {
  local test_pattern="$1"
  docker run --rm --network "$network_id" --read-only --user 1001 \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 64 --memory 128m --cpus 1 \
    --tmpfs '/tmp:rw,noexec,nosuid,nodev,size=8m' \
    --env 'PQC_OPENLDAP_STARTTLS_PORT=1389' \
    --env 'PQC_OPENLDAP_LDAPS_PORT=1636' \
    --env "PQC_OPENLDAP_DIAL_HOST=$server_name" \
    --env 'PQC_OPENLDAP_CA_FILE=/run/pqcscan/ca.crt' \
    --env 'PQC_OPENLDAP_WRONG_CA_FILE=/run/pqcscan/wrong-ca.crt' \
    --env 'PQC_OPENLDAP_SERVICE_PASSWORD_FILE=/run/pqcscan/service-password' \
    --env 'PQC_OPENLDAP_USER_PASSWORD_FILE=/run/pqcscan/user-password' \
    --mount "type=bind,source=$test_binary,target=/run/pqcscan/directory.test,readonly" \
    --mount "type=bind,source=$ca_cert,target=/run/pqcscan/ca.crt,readonly" \
    --mount "type=bind,source=$wrong_ca_cert,target=/run/pqcscan/wrong-ca.crt,readonly" \
    --mount "type=bind,source=$service_password_file,target=/run/pqcscan/service-password,readonly" \
    --mount "type=bind,source=$user_password_file,target=/run/pqcscan/user-password,readonly" \
    --entrypoint /run/pqcscan/directory.test "$image" -test.v -test.run "$test_pattern"
}

run_flow_test() {
  docker run --rm --network "$network_id" --read-only --user 1001 \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 64 --memory 128m --cpus 1 \
    --tmpfs '/tmp:rw,noexec,nosuid,nodev,size=8m' \
    --env 'PQC_OPENLDAP_LDAPS_PORT=1636' \
    --env "PQC_OPENLDAP_DIAL_HOST=$server_name" \
    --env 'PQC_OPENLDAP_CA_FILE=/run/pqcscan/ca.crt' \
    --env 'PQC_OPENLDAP_SERVICE_PASSWORD_FILE=/run/pqcscan/service-password' \
    --env 'PQC_OPENLDAP_USER_PASSWORD_FILE=/run/pqcscan/user-password' \
    --mount "type=bind,source=$flow_test_binary,target=/run/pqcscan/directory-flow.test,readonly" \
    --mount "type=bind,source=$ca_cert,target=/run/pqcscan/ca.crt,readonly" \
    --mount "type=bind,source=$service_password_file,target=/run/pqcscan/service-password,readonly" \
    --mount "type=bind,source=$user_password_file,target=/run/pqcscan/user-password,readonly" \
    --entrypoint /run/pqcscan/directory-flow.test "$image" -test.v -test.run '^TestOpenLDAPPrivateTestProducesOnlyMinimizedProof$'
}

run_login_test() {
  docker run --rm --network "$network_id" --read-only --user 1001 \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 64 --memory 128m --cpus 1 \
    --tmpfs '/tmp:rw,noexec,nosuid,nodev,size=8m' \
    --env 'PQC_OPENLDAP_LDAPS_PORT=1636' \
    --env "PQC_OPENLDAP_DIAL_HOST=$server_name" \
    --env 'PQC_OPENLDAP_CA_FILE=/run/pqcscan/ca.crt' \
    --env 'PQC_OPENLDAP_SERVICE_PASSWORD_FILE=/run/pqcscan/service-password' \
    --env 'PQC_OPENLDAP_USER_PASSWORD_FILE=/run/pqcscan/user-password' \
    --mount "type=bind,source=$login_test_binary,target=/run/pqcscan/directory-login.test,readonly" \
    --mount "type=bind,source=$ca_cert,target=/run/pqcscan/ca.crt,readonly" \
    --mount "type=bind,source=$service_password_file,target=/run/pqcscan/service-password,readonly" \
    --mount "type=bind,source=$user_password_file,target=/run/pqcscan/user-password,readonly" \
    --entrypoint /run/pqcscan/directory-login.test "$image" -test.v -test.run '^TestOpenLDAPRouteLoginCreatesAndRevalidatesMinimizedSession$'
}

if docker run --rm --network "$network_id" --read-only --cap-drop ALL \
  --entrypoint /usr/bin/timeout "$image" 3 /bin/bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' >/dev/null 2>&1; then
  echo 'error: disposable OpenLDAP network unexpectedly has external egress' >&2
  exit 1
fi

run_client_test '^TestOpenLDAP(EncryptedAuthentication|DeniesInvalidCredentialInjectionAndTrust)$'
run_flow_test
run_login_test

docker stop --time 3 "$container_id" >/dev/null
run_client_test '^TestOpenLDAPOutageFailsClosed$'

echo 'Disposable OpenLDAP LDAPS/StartTLS qualification passed'
