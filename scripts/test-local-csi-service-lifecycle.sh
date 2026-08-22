#!/bin/sh
set -eu

: "${PQC_LIFECYCLE_TEMPORARY:?PQC_LIFECYCLE_TEMPORARY is required}"
: "${PQC_LIFECYCLE_NAMESPACE:?PQC_LIFECYCLE_NAMESPACE is required}"
: "${PQC_LIFECYCLE_ORGANIZATION:?PQC_LIFECYCLE_ORGANIZATION is required}"
: "${PQC_LIFECYCLE_CONTROLLER_POD:?PQC_LIFECYCLE_CONTROLLER_POD is required}"
: "${PQC_LIFECYCLE_COLLECTOR_POD:?PQC_LIFECYCLE_COLLECTOR_POD is required}"
: "${PQC_LIFECYCLE_BROKER_POD:?PQC_LIFECYCLE_BROKER_POD is required}"
: "${PQC_LIFECYCLE_CONTROLLER_URI:?PQC_LIFECYCLE_CONTROLLER_URI is required}"
: "${PQC_LIFECYCLE_COLLECTOR_URI:?PQC_LIFECYCLE_COLLECTOR_URI is required}"
: "${PQC_LIFECYCLE_BROKER_URI:?PQC_LIFECYCLE_BROKER_URI is required}"
: "${PQC_LIFECYCLE_BROKER_SERVER_NAME:?PQC_LIFECYCLE_BROKER_SERVER_NAME is required}"
: "${PQC_LIFECYCLE_CLIENT_CA:?PQC_LIFECYCLE_CLIENT_CA is required}"
: "${PQC_LIFECYCLE_VAULT_CONTAINER:?PQC_LIFECYCLE_VAULT_CONTAINER is required}"
: "${PQC_LIFECYCLE_VAULT_ROOT_TOKEN:?PQC_LIFECYCLE_VAULT_ROOT_TOKEN is required}"
: "${PQC_LIFECYCLE_VAULT_TRANSPORT_CA:?PQC_LIFECYCLE_VAULT_TRANSPORT_CA is required}"

temporary="$PQC_LIFECYCLE_TEMPORARY"
namespace="$PQC_LIFECYCLE_NAMESPACE"
organization="$PQC_LIFECYCLE_ORGANIZATION"
controller_pod="$PQC_LIFECYCLE_CONTROLLER_POD"
collector_pod="$PQC_LIFECYCLE_COLLECTOR_POD"
broker_pod="$PQC_LIFECYCLE_BROKER_POD"
controller_uri="$PQC_LIFECYCLE_CONTROLLER_URI"
collector_uri="$PQC_LIFECYCLE_COLLECTOR_URI"
broker_uri="$PQC_LIFECYCLE_BROKER_URI"
broker_server_name="$PQC_LIFECYCLE_BROKER_SERVER_NAME"
client_ca="$PQC_LIFECYCLE_CLIENT_CA"
vault_container="$PQC_LIFECYCLE_VAULT_CONTAINER"
vault_root_token="$PQC_LIFECYCLE_VAULT_ROOT_TOKEN"
vault_transport_ca="$PQC_LIFECYCLE_VAULT_TRANSPORT_CA"
api_port=19443
broker_port=19444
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
  stop_pod_process "$broker_pod" /work/broker.pid
  stop_pod_process "$collector_pod" /work/api-revocation-probe.pid
  stop_pod_process "$collector_pod" /work/broker-revocation-probe.pid
  stop_host_process "$api_pid"
  stop_host_process "$projector_pid"
  if [ "$status" -ne 0 ]; then
    printf 'Live CSI service lifecycle failed\n' >&2
    kubectl -n "$namespace" exec "$controller_pod" -- tail -n 20 /work/controller.log >&2 2>/dev/null || true
    kubectl -n "$namespace" exec "$collector_pod" -- tail -n 20 /work/collector.log >&2 2>/dev/null || true
    kubectl -n "$namespace" exec "$broker_pod" -- tail -n 20 /work/broker.log >&2 2>/dev/null || true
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

refresh_public_crl() {
  curl --fail --silent --show-error --cacert "$vault_transport_ca" \
    https://127.0.0.1:18200/v1/pki/crl/pem > "$temporary/lifecycle-client.crl.next"
  chmod 0600 "$temporary/lifecycle-client.crl.next"
  mv "$temporary/lifecycle-client.crl.next" "$temporary/lifecycle-client.crl.pem"
}

revoke_serial() {
  serial_hex="$1"
  case "$serial_hex" in *[!0-9a-fA-F]*|'') printf 'invalid public certificate serial\n' >&2; return 1 ;; esac
  if [ $((${#serial_hex} % 2)) -ne 0 ]; then serial_hex="0${serial_hex}"; fi
  serial="$(printf '%s' "$serial_hex" | sed -E 's/(..)/\1:/g; s/:$//')"
  docker exec --env VAULT_ADDR=https://127.0.0.1:8200 --env VAULT_CACERT=/vault/tls/vault-ca.pem \
    --env "VAULT_TOKEN=$vault_root_token" "$vault_container" \
    vault write -format=json pki/revoke "serial_number=$serial" >/dev/null
  unset serial serial_hex
}

kubectl -n "$namespace" exec "$controller_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-controller-old.crt"
kubectl -n "$namespace" exec "$collector_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-collector-old.crt"
kubectl -n "$namespace" exec "$broker_pod" -- cat /client/tls.crt > "$temporary/lifecycle-broker-client-old.crt"
kubectl -n "$namespace" exec "$broker_pod" -- cat /server/tls.crt > "$temporary/lifecycle-broker-server-old.crt"
chmod 0600 "$temporary/lifecycle-controller-old.crt" "$temporary/lifecycle-collector-old.crt" \
  "$temporary/lifecycle-broker-client-old.crt" "$temporary/lifecycle-broker-server-old.crt"
controller_old_fingerprint="$(fingerprint "$temporary/lifecycle-controller-old.crt")"
collector_old_fingerprint="$(fingerprint "$temporary/lifecycle-collector-old.crt")"
broker_client_old_fingerprint="$(fingerprint "$temporary/lifecycle-broker-client-old.crt")"
broker_server_old_fingerprint="$(fingerprint "$temporary/lifecycle-broker-server-old.crt")"

write_plan() {
  controller_files="$1"
  collector_files="$2"
  broker_files="$3"
  cat > "$temporary/lifecycle-plan.next" <<EOF
{"schema_version":"1.0.0","trust_domain":"pqcscan.example","entries":[
  {"spiffe_id":"$controller_uri","certificate_files":$controller_files},
  {"spiffe_id":"$collector_uri","certificate_files":$collector_files},
  {"spiffe_id":"$broker_uri","certificate_files":$broker_files}
]}
EOF
  chmod 0600 "$temporary/lifecycle-plan.next"
  mv "$temporary/lifecycle-plan.next" "$temporary/lifecycle-plan.json"
}

write_plan "[\"$temporary/lifecycle-controller-old.crt\"]" "[\"$temporary/lifecycle-collector-old.crt\"]" \
  "[\"$temporary/lifecycle-broker-client-old.crt\"]"
refresh_public_crl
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
  PQC_API_TLS_CLIENT_CRL_FILE="$temporary/lifecycle-client.crl.pem" \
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

sync_broker_registry() {
  kubectl -n "$namespace" cp "$temporary/lifecycle-identities.json" "$broker_pod:/work/identities.next" >/dev/null
  kubectl -n "$namespace" exec "$broker_pod" -- mv /work/identities.next /work/identities.json
}

probe_broker() {
  kubectl -n "$namespace" exec "$collector_pod" -- /work/collector-broker-probe \
    --endpoint "https://${broker_pod_ip}:${broker_port}/v1/collector-repository-credentials" \
    --certificate /identity/tls.crt --private-key /identity/tls.key \
    --server-ca /work/broker-server-ca.crt --server-name "$broker_server_name" \
    --organization "$organization" --collector repository-collector-001
}

run_probe_broker() {
  if output="$(probe_broker 2>&1)"; then
    printf '%s' "$output"
    return 0
  fi
  printf '%s' "$output"
  return 1
}

run_probe_broker_transport_failure() {
  if output="$(kubectl -n "$namespace" exec "$collector_pod" -- /work/collector-broker-probe \
    --endpoint "https://${broker_pod_ip}:${broker_port}/v1/collector-repository-credentials" \
    --certificate /identity/tls.crt --private-key /identity/tls.key \
    --server-ca /work/broker-server-ca.crt --server-name "$broker_server_name" \
    --organization "$organization" --collector repository-collector-001 \
    --expect-transport-failure 2>&1)"; then
    printf '%s' "$output"
    return 0
  fi
  printf '%s' "$output"
  return 1
}

start_broker_process() {
  kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'nohup /work/pqcscan-collector-broker run --config /work/broker.json > /work/broker.log 2>&1 & echo $! > /work/broker.pid' >/dev/null
}

wait_broker_transport_down() {
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if run_probe_broker_transport_failure >/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

start_api
kubectl -n "$namespace" cp "$temporary/lifecycle-server-ca.crt" "$controller_pod:/work/api-ca.crt" >/dev/null
kubectl -n "$namespace" cp "$temporary/lifecycle-server-ca.crt" "$collector_pod:/work/api-ca.crt" >/dev/null
kubectl -n "$namespace" cp "$temporary/lifecycle-server-ca.crt" "$broker_pod:/work/api-ca.crt" >/dev/null
kubectl -n "$namespace" exec "$broker_pod" -- cat /server/ca.crt > "$temporary/lifecycle-broker-server-ca.crt"
kubectl -n "$namespace" cp "$temporary/lifecycle-broker-server-ca.crt" "$collector_pod:/work/broker-server-ca.crt" >/dev/null
kubectl -n "$namespace" cp "$temporary/lifecycle-client.crl.pem" "$broker_pod:/work/client.crl.pem" >/dev/null
sync_broker_registry
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$temporary/lifecycle-github-app.key" 2>/dev/null
chmod 0600 "$temporary/lifecycle-github-app.key"
kubectl -n "$namespace" cp "$temporary/lifecycle-github-app.key" "$broker_pod:/work/github-app.key" >/dev/null
cat > "$temporary/lifecycle-broker.json" <<EOF
{"schema_version":"2.0.0","listen_address":"0.0.0.0:${broker_port}","maximum_concurrent_requests":2,"server_tls":{"certificate_file":"/server/tls.crt","private_key_file":"/server/tls.key","client_ca_file":"/client/ca.crt","client_crl_file":"/work/client.crl.pem","workload_identity_file":"/work/identities.json","lifecycle":{"reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5}},"control_plane":{"base_url":"https://host.docker.internal:${api_port}","certificate_file":"/client/tls.crt","private_key_file":"/client/tls.key","server_ca_file":"/work/api-ca.crt","server_name":"host.docker.internal","expected_spiffe_id":"$broker_uri","request_timeout_seconds":2,"lifecycle":{"reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5}},"signing":{"adapter":"development_rsa_file","development_key_file":"/work/github-app.key"},"github":{"api_base_url":"https://api.github.com","api_version":"2022-11-28","allow_plaintext_loopback":false,"request_timeout_seconds":2,"app_client_id":"123456","repositories":[{"integration_id":"github-local","repository_id":"example/live-csi","installation_id":123456,"provider_repository_id":654321}]}}
EOF
chmod 0600 "$temporary/lifecycle-broker.json"
kubectl -n "$namespace" cp "$temporary/lifecycle-broker.json" "$broker_pod:/work/broker.json" >/dev/null
start_broker_process
broker_pod_ip="$(kubectl -n "$namespace" get pod "$broker_pod" -o jsonpath='{.status.podIP}')"
sleep 2
if ! kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'kill -0 "$(cat /work/broker.pid)"'; then
  printf 'broker did not sustain initial dual-purpose CSI service traffic\n' >&2
  exit 1
fi
if [ "$(probe_broker)" != "broker_mtls_authorization_denied" ]; then
  printf 'broker dual-purpose initial connection did not fail closed after API authorization\n' >&2
  exit 1
fi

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
if ! kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'kill -0 "$(cat /work/broker.pid)"'; then
  printf 'broker did not sustain initial CSI-authenticated service traffic\n' >&2
  exit 1
fi

if ! kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'kill -9 "$(cat /work/broker.pid)"'; then
  printf 'failed to inject broker process loss\n' >&2
  exit 1
fi
if ! wait_broker_transport_down; then
  printf 'expected transport failure not observed after broker process loss\n' >&2
  exit 1
fi
start_broker_process
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'kill -0 "$(cat /work/broker.pid)"'; then
    break
  fi
  sleep 1
done
if ! kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'kill -0 "$(cat /work/broker.pid)"'; then
  printf 'broker did not recover after process restart\n' >&2
  exit 1
fi
if [ "$(probe_broker)" != "broker_mtls_authorization_denied" ]; then
  printf 'broker did not reopen authorization path after restart\n' >&2
  exit 1
fi

if ! kubectl -n "$namespace" exec "$controller_pod" -- sh -c 'kill -0 "$(cat /work/controller.pid)"'; then
  printf 'controller did not survive broker process loss/recovery\n' >&2
  exit 1
fi
if ! kubectl -n "$namespace" exec "$collector_pod" -- sh -c 'kill -0 "$(cat /work/collector.pid)"'; then
  printf 'collector did not survive broker process loss/recovery\n' >&2
  exit 1
fi

rotation_complete=false
attempt=1
while [ "$attempt" -le 150 ]; do
  kubectl -n "$namespace" exec "$controller_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-controller-candidate.crt"
  kubectl -n "$namespace" exec "$collector_pod" -- cat /identity/tls.crt > "$temporary/lifecycle-collector-candidate.crt"
  kubectl -n "$namespace" exec "$broker_pod" -- cat /client/tls.crt > "$temporary/lifecycle-broker-client-candidate.crt"
  kubectl -n "$namespace" exec "$broker_pod" -- cat /server/tls.crt > "$temporary/lifecycle-broker-server-candidate.crt"
  if [ "$(fingerprint "$temporary/lifecycle-controller-candidate.crt")" != "$controller_old_fingerprint" ] && \
    [ "$(fingerprint "$temporary/lifecycle-collector-candidate.crt")" != "$collector_old_fingerprint" ] && \
    [ "$(fingerprint "$temporary/lifecycle-broker-client-candidate.crt")" != "$broker_client_old_fingerprint" ] && \
    [ "$(fingerprint "$temporary/lifecycle-broker-server-candidate.crt")" != "$broker_server_old_fingerprint" ]; then
    mv "$temporary/lifecycle-controller-candidate.crt" "$temporary/lifecycle-controller-new.crt"
    mv "$temporary/lifecycle-collector-candidate.crt" "$temporary/lifecycle-collector-new.crt"
    mv "$temporary/lifecycle-broker-client-candidate.crt" "$temporary/lifecycle-broker-client-new.crt"
    mv "$temporary/lifecycle-broker-server-candidate.crt" "$temporary/lifecycle-broker-server-new.crt"
    chmod 0600 "$temporary/lifecycle-controller-new.crt" "$temporary/lifecycle-collector-new.crt" \
      "$temporary/lifecycle-broker-client-new.crt" "$temporary/lifecycle-broker-server-new.crt"
    rotation_complete=true
    break
  fi
  sleep 1
  attempt=$((attempt + 1))
done
if [ "$rotation_complete" != true ]; then
  printf 'controller, collector, and broker CSI identities did not rotate within the reviewed bound\n' >&2
  exit 1
fi

controller_new_fingerprint="$(fingerprint "$temporary/lifecycle-controller-new.crt")"
collector_new_fingerprint="$(fingerprint "$temporary/lifecycle-collector-new.crt")"
broker_client_new_fingerprint="$(fingerprint "$temporary/lifecycle-broker-client-new.crt")"
broker_server_new_fingerprint="$(fingerprint "$temporary/lifecycle-broker-server-new.crt")"
write_plan "[\"$temporary/lifecycle-controller-old.crt\",\"$temporary/lifecycle-controller-new.crt\"]" \
  "[\"$temporary/lifecycle-collector-old.crt\",\"$temporary/lifecycle-collector-new.crt\"]" \
  "[\"$temporary/lifecycle-broker-client-old.crt\",\"$temporary/lifecycle-broker-client-new.crt\"]"
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if jq -e --arg controller "$controller_new_fingerprint" --arg collector "$collector_new_fingerprint" --arg broker "$broker_client_new_fingerprint" \
    '(.identities | length) == 6 and any(.identities[]; .certificate_sha384 == $controller) and any(.identities[]; .certificate_sha384 == $collector) and any(.identities[]; .certificate_sha384 == $broker)' \
    "$temporary/lifecycle-identities.json" >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! jq -e '(.identities | length) == 6' "$temporary/lifecycle-identities.json" >/dev/null; then
  printf 'bounded old/new enrollment overlap was not published\n' >&2
  exit 1
fi
sync_broker_registry

sleep 3
controller_cycles_before="$(kubectl -n "$namespace" exec "$controller_pod" -- grep -c no_transition /work/controller.log)"
restart_api
sleep 4
controller_cycles_after="$(kubectl -n "$namespace" exec "$controller_pod" -- grep -c no_transition /work/controller.log)"
if [ "$controller_cycles_after" -le "$controller_cycles_before" ]; then
  printf 'controller did not reconnect after CSI rotation\n' >&2
  exit 1
fi
if [ "$(probe_broker)" != "broker_mtls_authorization_denied" ]; then
  printf 'broker did not use renewed server and control-plane client identities\n' >&2
  exit 1
fi

write_plan "[\"$temporary/lifecycle-controller-new.crt\"]" "[\"$temporary/lifecycle-collector-new.crt\"]" \
  "[\"$temporary/lifecycle-broker-client-new.crt\"]"
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if jq -e --arg controller_old "$controller_old_fingerprint" --arg collector_old "$collector_old_fingerprint" --arg broker_old "$broker_client_old_fingerprint" \
    '(.identities | length) == 3 and all(.identities[]; .certificate_sha384 != $controller_old and .certificate_sha384 != $collector_old and .certificate_sha384 != $broker_old)' \
    "$temporary/lifecycle-identities.json" >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! jq -e '(.identities | length) == 3' "$temporary/lifecycle-identities.json" >/dev/null; then
  printf 'old enrollment was not removed\n' >&2
  exit 1
fi
sync_broker_registry

controller_cycles_before="$controller_cycles_after"
restart_api
sleep 4
controller_cycles_after="$(kubectl -n "$namespace" exec "$controller_pod" -- grep -c no_transition /work/controller.log)"
if [ "$controller_cycles_after" -le "$controller_cycles_before" ] || \
  ! kubectl -n "$namespace" exec "$collector_pod" -- sh -c 'kill -0 "$(cat /work/collector.pid)"' || \
  ! kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'kill -0 "$(cat /work/broker.pid)"'; then
  printf 'running workloads did not continue after old enrollment removal\n' >&2
  exit 1
fi
if [ "$(probe_broker)" != "broker_mtls_authorization_denied" ]; then
  printf 'broker did not continue after old client and server identity removal\n' >&2
  exit 1
fi

kubectl -n "$namespace" exec "$collector_pod" -- rm -f /work/api-revocation.trigger /work/broker-revocation.trigger \
  /work/api-revocation-probe.log /work/broker-revocation-probe.log
kubectl -n "$namespace" exec "$collector_pod" -- sh -c \
  'nohup /work/collector-broker-probe --endpoint "https://host.docker.internal:'"$api_port"'/readyz" --certificate /identity/tls.crt --private-key /identity/tls.key --server-ca /work/api-ca.crt --server-name host.docker.internal --organization '"$organization"' --collector repository-collector-001 --wait-file /work/api-revocation.trigger --expect-transport-failure > /work/api-revocation-probe.log 2>&1 & echo $! > /work/api-revocation-probe.pid'
kubectl -n "$namespace" exec "$collector_pod" -- sh -c \
  'nohup /work/collector-broker-probe --endpoint "https://'"$broker_pod_ip"':'"$broker_port"'/v1/collector-repository-credentials" --certificate /identity/tls.crt --private-key /identity/tls.key --server-ca /work/broker-server-ca.crt --server-name '"$broker_server_name"' --organization '"$organization"' --collector repository-collector-001 --wait-file /work/broker-revocation.trigger --expect-transport-failure > /work/broker-revocation-probe.log 2>&1 & echo $! > /work/broker-revocation-probe.pid'
for attempt in 1 2 3 4 5 6 7 8 9 10; do
	if kubectl -n "$namespace" exec "$collector_pod" -- sh -c \
		'grep -q probe_identity_loaded /work/api-revocation-probe.log && grep -q probe_identity_loaded /work/broker-revocation-probe.log' >/dev/null 2>&1; then break; fi
  sleep 1
done
api_revoked_serial="$(kubectl -n "$namespace" exec "$collector_pod" -- sed -n 's/^probe_identity_loaded://p' /work/api-revocation-probe.log | tr -d '\r')"
broker_revoked_serial="$(kubectl -n "$namespace" exec "$collector_pod" -- sed -n 's/^probe_identity_loaded://p' /work/broker-revocation-probe.log | tr -d '\r')"
if [ -z "$api_revoked_serial" ] || [ -z "$broker_revoked_serial" ]; then
  printf 'revocation probes did not retain a bounded in-memory client identity\n' >&2
  exit 1
fi
revoke_serial "$api_revoked_serial"
if [ "$broker_revoked_serial" != "$api_revoked_serial" ]; then revoke_serial "$broker_revoked_serial"; fi
unset api_revoked_serial broker_revoked_serial
refresh_public_crl
kubectl -n "$namespace" cp "$temporary/lifecycle-client.crl.pem" "$broker_pod:/work/client.crl.next" >/dev/null
kubectl -n "$namespace" exec "$broker_pod" -- mv /work/client.crl.next /work/client.crl.pem
sleep 3
kubectl -n "$namespace" exec "$collector_pod" -- touch /work/api-revocation.trigger /work/broker-revocation.trigger
for attempt in 1 2 3 4 5 6 7 8 9 10; do
	if kubectl -n "$namespace" exec "$collector_pod" -- sh -c \
		'grep -q revocation_transport_denied /work/api-revocation-probe.log && grep -q revocation_transport_denied /work/broker-revocation-probe.log' >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! kubectl -n "$namespace" exec "$collector_pod" -- sh -c \
  'grep -q revocation_transport_denied /work/api-revocation-probe.log && grep -q revocation_transport_denied /work/broker-revocation-probe.log'; then
  printf 'API or broker accepted a freshly revoked in-memory client identity\n' >&2
  exit 1
fi
controller_cycles_before="$controller_cycles_after"
sleep 2
controller_cycles_after="$(kubectl -n "$namespace" exec "$controller_pod" -- grep -c no_transition /work/controller.log)"
if [ "$controller_cycles_after" -le "$controller_cycles_before" ] || \
  ! kubectl -n "$namespace" exec "$broker_pod" -- sh -c 'kill -0 "$(cat /work/broker.pid)"'; then
  printf 'unrevoked controller or broker service was disrupted by scoped revocation\n' >&2
  exit 1
fi

if grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-csi-lifecycle-user-token' \
  "$temporary/lifecycle-api.log" "$temporary/lifecycle-projector.log" >/dev/null 2>&1; then
  printf 'lifecycle output exposed private or bearer material\n' >&2
  exit 1
fi
if kubectl -n "$namespace" exec "$controller_pod" -- grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-csi-lifecycle-user-token' /work/controller.log >/dev/null 2>&1 || \
  kubectl -n "$namespace" exec "$collector_pod" -- grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-csi-lifecycle-user-token' /work/collector.log >/dev/null 2>&1 || \
  kubectl -n "$namespace" exec "$broker_pod" -- grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-csi-lifecycle-user-token' /work/broker.log >/dev/null 2>&1; then
  printf 'workload output exposed private or bearer material\n' >&2
  exit 1
fi

stop_pod_process "$collector_pod" /work/collector.pid
stop_pod_process "$controller_pod" /work/controller.pid
stop_pod_process "$broker_pod" /work/broker.pid
stop_host_process "$api_pid"; api_pid=""
stop_host_process "$projector_pid"; projector_pid=""
trap - EXIT HUP INT TERM
printf 'Live CSI rotation, broker process recovery, overlap, removal, reconnection, and API/broker client revocation passed\n'
