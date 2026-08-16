#!/bin/sh
set -eu

: "${PQC_LIFECYCLE_TEMPORARY:?PQC_LIFECYCLE_TEMPORARY is required}"
: "${PQC_LIFECYCLE_NAMESPACE:?PQC_LIFECYCLE_NAMESPACE is required}"
: "${PQC_LIFECYCLE_ORGANIZATION:?PQC_LIFECYCLE_ORGANIZATION is required}"
: "${PQC_LIFECYCLE_CONTROLLER_POD:?PQC_LIFECYCLE_CONTROLLER_POD is required}"
: "${PQC_LIFECYCLE_COLLECTOR_POD:?PQC_LIFECYCLE_COLLECTOR_POD is required}"
: "${PQC_LIFECYCLE_CONTROLLER_URI:?PQC_LIFECYCLE_CONTROLLER_URI is required}"
: "${PQC_LIFECYCLE_COLLECTOR_URI:?PQC_LIFECYCLE_COLLECTOR_URI is required}"
: "${PQC_LIFECYCLE_BROKER_URI:?PQC_LIFECYCLE_BROKER_URI is required}"
: "${PQC_LIFECYCLE_CLIENT_CA:?PQC_LIFECYCLE_CLIENT_CA is required}"

temporary="$PQC_LIFECYCLE_TEMPORARY"
namespace="$PQC_LIFECYCLE_NAMESPACE"
organization="$PQC_LIFECYCLE_ORGANIZATION"
controller_pod="$PQC_LIFECYCLE_CONTROLLER_POD"
collector_pod="$PQC_LIFECYCLE_COLLECTOR_POD"
controller_uri="$PQC_LIFECYCLE_CONTROLLER_URI"
collector_uri="$PQC_LIFECYCLE_COLLECTOR_URI"
broker_uri="$PQC_LIFECYCLE_BROKER_URI"
client_ca="$PQC_LIFECYCLE_CLIENT_CA"
api_port=19443
api_pid=""
projector_pid=""

stop_host_process() {
  process="$1"
  if [ -n "$process" ] && kill -0 "$process" >/dev/null 2>&1; then
    kill -TERM "$process" >/dev/null 2>&1 || true
    wait "$process" >/dev/null 2>&1 || true
  fi
}

stop_pod_process() {
  pod="$1"
  pid_file="$2"
  kubectl -n "$namespace" exec "$pod" -- sh -c "if test -s '$pid_file'; then kill -TERM \"\$(cat '$pid_file')\" >/dev/null 2>&1 || true; fi" >/dev/null 2>&1 || true
}

cleanup() {
  status=$?
  stop_pod_process "$collector_pod" /work/collector.pid
  stop_pod_process "$controller_pod" /work/controller.pid
  stop_host_process "$api_pid"
  stop_host_process "$projector_pid"
  if [ "$status" -ne 0 ]; then
    printf 'Live CSI service lifecycle failed\n' >&2
    kubectl -n "$namespace" exec "$controller_pod" -- tail -n 20 /work/controller.log >&2 2>/dev/null || true
    kubectl -n "$namespace" exec "$collector_pod" -- tail -n 20 /work/collector.log >&2 2>/dev/null || true
    if [ -s "$temporary/lifecycle-api.log" ]; then tail -n 20 "$temporary/lifecycle-api.log" >&2; fi
  fi
}
trap cleanup EXIT HUP INT TERM

if [ ! -f .env ]; then
  printf 'local .env is required for the disposable PostgreSQL service\n' >&2
  exit 1
fi
for command in openssl curl jq kubectl docker nc; do
  if ! command -v "$command" >/dev/null 2>&1; then
    printf 'required lifecycle command is unavailable: %s\n' "$command" >&2
    exit 1
  fi
done
if nc -z 127.0.0.1 "$api_port" >/dev/null 2>&1; then
  printf 'refusing to reuse occupied lifecycle API port\n' >&2
  exit 1
fi

set -a
. ./.env
set +a
: "${PQC_POSTGRES_PORT:?PQC_POSTGRES_PORT is required}"
: "${PQC_POSTGRES_DB:?PQC_POSTGRES_DB is required}"
: "${PQC_POSTGRES_ADMIN_USER:?PQC_POSTGRES_ADMIN_USER is required}"
: "${PQC_POSTGRES_ADMIN_PASSWORD:?PQC_POSTGRES_ADMIN_PASSWORD is required}"
: "${PQC_POSTGRES_APP_PASSWORD:?PQC_POSTGRES_APP_PASSWORD is required}"
PQC_POSTGRES_ADMIN_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=$PQC_POSTGRES_ADMIN_USER password=$PQC_POSTGRES_ADMIN_PASSWORD sslmode=disable"
PQC_POSTGRES_APP_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=pqcscan_app password=$PQC_POSTGRES_APP_PASSWORD sslmode=disable"
export PQC_POSTGRES_ADMIN_DSN PQC_POSTGRES_APP_DSN

docker compose up -d postgres >/dev/null
"$temporary/pqcscan-db" migrate >/dev/null
"$temporary/pqcscan-db" provision-organization --id "$organization" --name "Live CSI Lifecycle Qualification" >/dev/null

openssl ecparam -name secp384r1 -genkey -noout -out "$temporary/lifecycle-server-ca.key" 2>/dev/null
openssl req -x509 -new -sha384 -key "$temporary/lifecycle-server-ca.key" -days 1 \
  -subj /CN=PQCScan-Local-Lifecycle-Server-CA -out "$temporary/lifecycle-server-ca.crt" 2>/dev/null
openssl ecparam -name secp384r1 -genkey -noout -out "$temporary/lifecycle-api.key" 2>/dev/null
openssl req -new -sha384 -key "$temporary/lifecycle-api.key" -subj / -out "$temporary/lifecycle-api.csr" 2>/dev/null
cat > "$temporary/lifecycle-api.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,serverAuth
subjectAltName=DNS:host.docker.internal
EOF
openssl x509 -req -sha384 -in "$temporary/lifecycle-api.csr" -CA "$temporary/lifecycle-server-ca.crt" \
  -CAkey "$temporary/lifecycle-server-ca.key" -CAcreateserial -days 1 -extfile "$temporary/lifecycle-api.ext" \
  -out "$temporary/lifecycle-api.crt" 2>/dev/null
chmod 0600 "$temporary/lifecycle-server-ca.key" "$temporary/lifecycle-api.key"

cat > "$temporary/lifecycle-api-credentials.json" <<EOF
{"credentials":[{"token":"local-csi-lifecycle-user-token-0000000000000001","organization_id":"$organization","subject":"local-admin","principal_type":"user","roles":["organization-admin"]}]}
EOF
chmod 0600 "$temporary/lifecycle-api-credentials.json"

fingerprint() {
  openssl x509 -in "$1" -outform DER 2>/dev/null | openssl dgst -sha384 | sed 's/^.*= //'
}

kubectl -n "$namespace" exec "$controller_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-controller-old.crt"
kubectl -n "$namespace" exec "$collector_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-collector-old.crt"
cp "$temporary/broker-client.crt" "$temporary/lifecycle-broker.crt"
chmod 0600 "$temporary/lifecycle-controller-old.crt" "$temporary/lifecycle-collector-old.crt" "$temporary/lifecycle-broker.crt"
controller_old_fingerprint="$(fingerprint "$temporary/lifecycle-controller-old.crt")"
collector_old_fingerprint="$(fingerprint "$temporary/lifecycle-collector-old.crt")"

write_plan() {
  controller_files="$1"
  collector_files="$2"
  cat > "$temporary/lifecycle-plan.next" <<EOF
{"schema_version":"1.0.0","trust_domain":"pqcscan.example","entries":[
  {"spiffe_id":"$controller_uri","certificate_files":$controller_files},
  {"spiffe_id":"$collector_uri","certificate_files":$collector_files},
  {"spiffe_id":"$broker_uri","certificate_files":["$temporary/lifecycle-broker.crt"]}
]}
EOF
  chmod 0600 "$temporary/lifecycle-plan.next"
  mv "$temporary/lifecycle-plan.next" "$temporary/lifecycle-plan.json"
}

write_plan "[\"$temporary/lifecycle-controller-old.crt\"]" "[\"$temporary/lifecycle-collector-old.crt\"]"
"$temporary/pqcscan-enrollment-projector" run --plan "$temporary/lifecycle-plan.json" \
  --output "$temporary/lifecycle-identities.json" --interval-seconds 1 > "$temporary/lifecycle-projector.log" 2>&1 &
projector_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ -s "$temporary/lifecycle-identities.json" ]; then break; fi
  sleep 1
done
if [ ! -s "$temporary/lifecycle-identities.json" ]; then
  printf 'initial lifecycle registry was not published\n' >&2
  exit 1
fi

start_api() {
  PQC_API_LISTEN="0.0.0.0:${api_port}" \
  PQC_API_CREDENTIALS_FILE="$temporary/lifecycle-api-credentials.json" \
  PQC_API_MTLS_IDENTITIES_FILE="$temporary/lifecycle-identities.json" \
  PQC_API_TLS_CERT_FILE="$temporary/lifecycle-api.crt" \
  PQC_API_TLS_KEY_FILE="$temporary/lifecycle-api.key" \
  PQC_API_TLS_CLIENT_CA_FILE="$client_ca" \
  PQC_API_TLS_RELOAD_INTERVAL_SECONDS=1 \
  PQC_API_TLS_REFRESH_BEFORE_SECONDS=60 \
  PQC_API_TLS_MAX_STALENESS_SECONDS=5 \
  "$temporary/pqcscan-api" > "$temporary/lifecycle-api.log" 2>&1 &
  api_pid=$!
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if curl --fail --silent --resolve "host.docker.internal:${api_port}:127.0.0.1" \
      --cacert "$temporary/lifecycle-server-ca.crt" "https://host.docker.internal:${api_port}/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  printf 'lifecycle API did not become ready\n' >&2
  return 1
}

restart_api() {
  stop_host_process "$api_pid"
  api_pid=""
  start_api
}

start_api
kubectl -n "$namespace" cp "$temporary/lifecycle-server-ca.crt" "$controller_pod:/work/api-ca.crt" >/dev/null
kubectl -n "$namespace" cp "$temporary/lifecycle-server-ca.crt" "$collector_pod:/work/api-ca.crt" >/dev/null
cat > "$temporary/lifecycle-controller.json" <<EOF
{"schema_version":"1.0.0","control_plane":{"base_url":"https://host.docker.internal:${api_port}","expected_organization_id":"$organization","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"/identity/tls.crt","private_key_file":"/identity/tls.key","server_ca_file":"/work/api-ca.crt","server_name":"host.docker.internal","expected_spiffe_id":"$controller_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2,"max_response_bytes":65536},"controller":{"poll_interval_milliseconds":250,"initial_error_backoff_milliseconds":100,"maximum_error_backoff_milliseconds":500,"shutdown_grace_seconds":2,"shutdown_abort_wait_seconds":1,"max_consecutive_errors":10},"health":{"listen_address":"127.0.0.1:19091","allow_non_loopback":false}}
EOF
cat > "$temporary/lifecycle-collector.json" <<EOF
{"schema_version":"1.0.0","control_plane":{"base_url":"https://host.docker.internal:${api_port}","expected_organization_id":"$organization","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"/identity/tls.crt","private_key_file":"/identity/tls.key","server_ca_file":"/work/api-ca.crt","server_name":"host.docker.internal","expected_spiffe_id":"$collector_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2},"credential_broker":{"base_url":"https://host.docker.internal:${api_port}","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"/identity/tls.crt","private_key_file":"/identity/tls.key","server_ca_file":"/work/api-ca.crt","server_name":"host.docker.internal","expected_spiffe_id":"$collector_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2},"github":{"base_url":"https://api.github.com","allow_plaintext_loopback":false,"request_timeout_seconds":2,"repositories":[{"integration_id":"github-local","repository_id":"example/live-csi","owner":"example","name":"live-csi"}]},"runner":{"poll_interval_milliseconds":250,"initial_error_backoff_milliseconds":100,"maximum_error_backoff_milliseconds":500,"max_consecutive_errors":10},"health":{"listen_address":"127.0.0.1:19092","allow_non_loopback":false}}
EOF
chmod 0600 "$temporary/lifecycle-controller.json" "$temporary/lifecycle-collector.json"
kubectl -n "$namespace" cp "$temporary/lifecycle-controller.json" "$controller_pod:/work/controller.json" >/dev/null
kubectl -n "$namespace" cp "$temporary/lifecycle-collector.json" "$collector_pod:/work/collector.json" >/dev/null
kubectl -n "$namespace" exec "$controller_pod" -- sh -c 'nohup /work/pqcscan-controller run --config /work/controller.json > /work/controller.log 2>&1 & echo $! > /work/controller.pid' >/dev/null
kubectl -n "$namespace" exec "$collector_pod" -- sh -c 'nohup /work/pqcscan-collector run --config /work/collector.json > /work/collector.log 2>&1 & echo $! > /work/collector.pid' >/dev/null
sleep 4
if ! kubectl -n "$namespace" exec "$controller_pod" -- sh -c 'kill -0 "$(cat /work/controller.pid)" && grep -q no_transition /work/controller.log'; then
  printf 'controller did not sustain initial CSI-authenticated service traffic\n' >&2
  exit 1
fi
if ! kubectl -n "$namespace" exec "$collector_pod" -- sh -c 'kill -0 "$(cat /work/collector.pid)"'; then
  printf 'collector did not sustain initial CSI-authenticated service traffic\n' >&2
  exit 1
fi

rotation_complete=false
attempt=1
while [ "$attempt" -le 150 ]; do
  kubectl -n "$namespace" exec "$controller_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-controller-candidate.crt"
  kubectl -n "$namespace" exec "$collector_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-collector-candidate.crt"
  if [ "$(fingerprint "$temporary/lifecycle-controller-candidate.crt")" != "$controller_old_fingerprint" ] && \
    [ "$(fingerprint "$temporary/lifecycle-collector-candidate.crt")" != "$collector_old_fingerprint" ]; then
    mv "$temporary/lifecycle-controller-candidate.crt" "$temporary/lifecycle-controller-new.crt"
    mv "$temporary/lifecycle-collector-candidate.crt" "$temporary/lifecycle-collector-new.crt"
    chmod 0600 "$temporary/lifecycle-controller-new.crt" "$temporary/lifecycle-collector-new.crt"
    rotation_complete=true
    break
  fi
  sleep 1
  attempt=$((attempt + 1))
done
if [ "$rotation_complete" != true ]; then
  printf 'CSI identities did not rotate within the reviewed bound\n' >&2
  exit 1
fi

controller_new_fingerprint="$(fingerprint "$temporary/lifecycle-controller-new.crt")"
collector_new_fingerprint="$(fingerprint "$temporary/lifecycle-collector-new.crt")"
write_plan "[\"$temporary/lifecycle-controller-old.crt\",\"$temporary/lifecycle-controller-new.crt\"]" \
  "[\"$temporary/lifecycle-collector-old.crt\",\"$temporary/lifecycle-collector-new.crt\"]"
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if jq -e --arg controller "$controller_new_fingerprint" --arg collector "$collector_new_fingerprint" \
    '(.identities | length) == 5 and any(.identities[]; .certificate_sha384 == $controller) and any(.identities[]; .certificate_sha384 == $collector)' \
    "$temporary/lifecycle-identities.json" >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! jq -e '(.identities | length) == 5' "$temporary/lifecycle-identities.json" >/dev/null; then
  printf 'bounded old/new enrollment overlap was not published\n' >&2
  exit 1
fi

sleep 3
controller_cycles_before="$(kubectl -n "$namespace" exec "$controller_pod" -- grep -c no_transition /work/controller.log)"
restart_api
sleep 4
controller_cycles_after="$(kubectl -n "$namespace" exec "$controller_pod" -- grep -c no_transition /work/controller.log)"
if [ "$controller_cycles_after" -le "$controller_cycles_before" ]; then
  printf 'controller did not reconnect after CSI rotation\n' >&2
  exit 1
fi

write_plan "[\"$temporary/lifecycle-controller-new.crt\"]" "[\"$temporary/lifecycle-collector-new.crt\"]"
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if jq -e --arg controller_old "$controller_old_fingerprint" --arg collector_old "$collector_old_fingerprint" \
    '(.identities | length) == 3 and all(.identities[]; .certificate_sha384 != $controller_old and .certificate_sha384 != $collector_old)' \
    "$temporary/lifecycle-identities.json" >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! jq -e '(.identities | length) == 3' "$temporary/lifecycle-identities.json" >/dev/null; then
  printf 'old enrollment was not removed\n' >&2
  exit 1
fi

controller_cycles_before="$controller_cycles_after"
restart_api
sleep 4
controller_cycles_after="$(kubectl -n "$namespace" exec "$controller_pod" -- grep -c no_transition /work/controller.log)"
if [ "$controller_cycles_after" -le "$controller_cycles_before" ] || \
  ! kubectl -n "$namespace" exec "$collector_pod" -- sh -c 'kill -0 "$(cat /work/collector.pid)"'; then
  printf 'running workloads did not continue after old enrollment removal\n' >&2
  exit 1
fi

if grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-csi-lifecycle-user-token' \
  "$temporary/lifecycle-api.log" "$temporary/lifecycle-projector.log" >/dev/null 2>&1; then
  printf 'lifecycle output exposed private or bearer material\n' >&2
  exit 1
fi
if kubectl -n "$namespace" exec "$controller_pod" -- grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-csi-lifecycle-user-token' /work/controller.log >/dev/null 2>&1 || \
  kubectl -n "$namespace" exec "$collector_pod" -- grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-csi-lifecycle-user-token' /work/collector.log >/dev/null 2>&1; then
  printf 'workload output exposed private or bearer material\n' >&2
  exit 1
fi

stop_pod_process "$collector_pod" /work/collector.pid
stop_pod_process "$controller_pod" /work/controller.pid
stop_host_process "$api_pid"; api_pid=""
stop_host_process "$projector_pid"; projector_pid=""
trap - EXIT HUP INT TERM
printf 'Live CSI controller and collector rotation, overlap, removal, and reconnection passed\n'
