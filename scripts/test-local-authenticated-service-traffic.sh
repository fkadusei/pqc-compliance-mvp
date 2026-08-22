#!/bin/sh
set -eu

temporary="$(mktemp -d)"
organization="service-traffic-org"
controller_uri="spiffe://pqcscan.example/organizations/${organization}/discovery-controllers/discovery-controller-001"
collector_uri="spiffe://pqcscan.example/organizations/${organization}/repository-collectors/repository-collector-001"
broker_uri="spiffe://pqcscan.example/organizations/${organization}/credential-brokers/credential-broker-001"
api_port=18443
broker_port=18444
broker_b_port=18445
provider_denial_port=18446
controller_health_port=19091
collector_health_port=19092
controller_b_health_port=19093
collector_b_health_port=19094
phase=preflight
api_pid=""
broker_pid=""
broker_b_pid=""
controller_pid=""
controller_b_pid=""
collector_pid=""
collector_b_pid=""
projector_pid=""
provider_pid=""
postgres_interrupted=false
github_api_base_url="https://api.github.com"
github_allow_plaintext_loopback=false
signer_fixture_id="signer-recovery-$(date +%s)-$$"
signer_repository_id="example/${signer_fixture_id}"

progress() { phase="$1"; printf 'Authenticated service traffic phase: %s\n' "$phase"; }

stop_process() {
  pid="$1"
  if [ -n "$pid" ] && kill -0 "$pid" >/dev/null 2>&1; then
    kill -TERM "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  fi
}

cleanup() {
  status=$?
  stop_process "$collector_b_pid"
  stop_process "$collector_pid"
  stop_process "$controller_b_pid"
  stop_process "$controller_pid"
  stop_process "$broker_b_pid"
  stop_process "$broker_pid"
  stop_process "$api_pid"
  stop_process "$projector_pid"
	stop_process "$provider_pid"
	if [ "$postgres_interrupted" = true ]; then
		docker compose up -d postgres >/dev/null 2>&1 || true
	fi
  if [ "$status" -ne 0 ]; then
    for log in api broker broker-b controller controller-b collector collector-b projector provider; do
      if [ -s "$temporary/${log}.log" ]; then
        printf '%s diagnostic:\n' "$log" >&2
        tail -n 20 "$temporary/${log}.log" >&2
      fi
    done
    printf 'Authenticated service traffic drill failed during phase %s\n' "$phase" >&2
  fi
  rm -rf "$temporary"
}
trap cleanup EXIT HUP INT TERM

for command in openssl curl jq docker go nc; do
  if ! command -v "$command" >/dev/null 2>&1; then
    printf 'required command is unavailable: %s\n' "$command" >&2
    exit 1
  fi
done
if [ ! -f .env ]; then
  printf 'local .env is required; copy .env.example and configure the disposable PostgreSQL service\n' >&2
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

for port in "$api_port" "$broker_port" "$broker_b_port" "$provider_denial_port" "$controller_health_port" "$collector_health_port" \
  "$controller_b_health_port" "$collector_b_health_port"; do
  if nc -z 127.0.0.1 "$port" >/dev/null 2>&1; then
    printf 'refusing to reuse occupied local port %s\n' "$port" >&2
    exit 1
  fi
done

progress build
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-api" ./cmd/pqcscan-api
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-db" ./cmd/pqcscan-db
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-controller" ./cmd/pqcscan-controller
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-collector" ./cmd/pqcscan-collector
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-collector-broker" ./cmd/pqcscan-collector-broker
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/pqcscan-enrollment-projector" ./cmd/pqcscan-enrollment-projector
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/collector-broker-probe" ./scripts/helpers/collector-broker-probe
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/authorized-signer-fixture" ./scripts/helpers/authorized-signer-fixture
env GOCACHE="$PWD/.cache/go-build" go build -trimpath -o "$temporary/github-token-denial-server" ./scripts/helpers/github-token-denial-server

progress postgres
docker compose up -d postgres >/dev/null
"$temporary/pqcscan-db" migrate >/dev/null
"$temporary/pqcscan-db" provision-organization --id "$organization" --name "Service Traffic Qualification" >/dev/null

progress certificates
openssl ecparam -name secp384r1 -genkey -noout -out "$temporary/ca.key" 2>/dev/null
openssl req -x509 -new -sha384 -key "$temporary/ca.key" -days 1 -subj /CN=PQCScan-Local-Service-Traffic-CA -out "$temporary/ca.crt" 2>/dev/null

issue_client() {
  name="$1"
  uri="$2"
  cat > "$temporary/${name}.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,clientAuth
subjectAltName=URI:${uri}
EOF
  openssl ecparam -name secp384r1 -genkey -noout -out "$temporary/${name}.key" 2>/dev/null
  openssl req -new -sha384 -key "$temporary/${name}.key" -subj / -out "$temporary/${name}.csr" 2>/dev/null
  openssl x509 -req -sha384 -in "$temporary/${name}.csr" -CA "$temporary/ca.crt" -CAkey "$temporary/ca.key" \
    -CAcreateserial -days 1 -extfile "$temporary/${name}.ext" -out "$temporary/${name}.crt" 2>/dev/null
  chmod 0600 "$temporary/${name}.key"
}

issue_server() {
  name="$1"
  cat > "$temporary/${name}.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
  openssl ecparam -name secp384r1 -genkey -noout -out "$temporary/${name}.key" 2>/dev/null
  openssl req -new -sha384 -key "$temporary/${name}.key" -subj / -out "$temporary/${name}.csr" 2>/dev/null
  openssl x509 -req -sha384 -in "$temporary/${name}.csr" -CA "$temporary/ca.crt" -CAkey "$temporary/ca.key" \
    -CAcreateserial -days 1 -extfile "$temporary/${name}.ext" -out "$temporary/${name}.crt" 2>/dev/null
  chmod 0600 "$temporary/${name}.key"
}

issue_client controller "$controller_uri"
issue_client collector "$collector_uri"
issue_client broker-client "$broker_uri"
issue_client controller-b "$controller_uri"
issue_client collector-b "$collector_uri"
issue_client broker-client-b "$broker_uri"
issue_client controller-c "$controller_uri"
issue_client collector-c "$collector_uri"
issue_client broker-client-c "$broker_uri"
issue_client controller-d "$controller_uri"
issue_client collector-d "$collector_uri"
issue_client broker-client-d "$broker_uri"
issue_server api-server
issue_server broker-server
issue_server broker-server-b
issue_server broker-server-c
issue_server broker-server-d
chmod 0600 "$temporary/ca.key"

fingerprint() {
  openssl x509 -in "$1" -outform DER 2>/dev/null | openssl dgst -sha384 | sed 's/^.*= //'
}

write_enrollment_plan() {
  controller_files="$1"
  collector_files="$2"
  broker_files="$3"
  cat > "$temporary/enrollment-plan.next" <<EOF
{"schema_version":"1.0.0","trust_domain":"pqcscan.example","entries":[
  {"spiffe_id":"$controller_uri","certificate_files":$controller_files},
  {"spiffe_id":"$collector_uri","certificate_files":$collector_files},
  {"spiffe_id":"$broker_uri","certificate_files":$broker_files}
]}
EOF
  chmod 0600 "$temporary/enrollment-plan.next"
  mv "$temporary/enrollment-plan.next" "$temporary/enrollment-plan.json"
}

wait_enrollment_pair() {
  removed_controller="$1"
  added_controller="$2"
  removed_collector="$3"
  added_collector="$4"
  removed_broker="$5"
  added_broker="$6"
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if jq -e --arg rc "$removed_controller" --arg ac "$added_controller" \
      --arg rl "$removed_collector" --arg al "$added_collector" \
      --arg rb "$removed_broker" --arg ab "$added_broker" \
      '(.identities | length) == 6 and
       any(.identities[]; .certificate_sha384 == $ac) and all(.identities[]; .certificate_sha384 != $rc) and
       any(.identities[]; .certificate_sha384 == $al) and all(.identities[]; .certificate_sha384 != $rl) and
       any(.identities[]; .certificate_sha384 == $ab) and all(.identities[]; .certificate_sha384 != $rb)' \
      "$temporary/workload-identities.json" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

write_enrollment_plan \
  "[\"$temporary/controller.crt\",\"$temporary/controller-b.crt\"]" \
  "[\"$temporary/collector.crt\",\"$temporary/collector-b.crt\"]" \
  "[\"$temporary/broker-client.crt\",\"$temporary/broker-client-b.crt\"]"
"$temporary/pqcscan-enrollment-projector" run --plan "$temporary/enrollment-plan.json" \
  --output "$temporary/workload-identities.json" --interval-seconds 1 > "$temporary/projector.log" 2>&1 &
projector_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if [ -s "$temporary/workload-identities.json" ]; then break; fi
  sleep 1
done
if [ ! -s "$temporary/workload-identities.json" ]; then
  printf 'enrollment registry was not published\n' >&2
  exit 1
fi

cat > "$temporary/api-credentials.json" <<EOF
{"credentials":[{"token":"local-service-traffic-user-token-0000000000000001","organization_id":"$organization","subject":"local-admin","principal_type":"user","roles":["organization-admin"]}]}
EOF
chmod 0600 "$temporary/api-credentials.json"

progress api
PQC_API_LISTEN="127.0.0.1:${api_port}" \
PQC_API_CREDENTIALS_FILE="$temporary/api-credentials.json" \
PQC_API_MTLS_IDENTITIES_FILE="$temporary/workload-identities.json" \
PQC_API_TLS_CERT_FILE="$temporary/api-server.crt" \
PQC_API_TLS_KEY_FILE="$temporary/api-server.key" \
PQC_API_TLS_CLIENT_CA_FILE="$temporary/ca.crt" \
PQC_API_TLS_RELOAD_INTERVAL_SECONDS=1 \
PQC_API_TLS_REFRESH_BEFORE_SECONDS=60 \
PQC_API_TLS_MAX_STALENESS_SECONDS=5 \
"$temporary/pqcscan-api" > "$temporary/api.log" 2>&1 &
api_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if curl --fail --silent --cacert "$temporary/ca.crt" "https://localhost:${api_port}/readyz" >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! curl --fail --silent --cacert "$temporary/ca.crt" "https://localhost:${api_port}/readyz" >/dev/null; then
  printf 'real API did not become ready\n' >&2
  exit 1
fi

write_controller_config() {
  config_name="$1"
  certificate_name="$2"
  health_port="$3"
  cat > "$temporary/${config_name}.json" <<EOF
{"schema_version":"1.0.0","control_plane":{"base_url":"https://localhost:${api_port}","expected_organization_id":"$organization","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"$temporary/${certificate_name}.crt","private_key_file":"$temporary/${certificate_name}.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$controller_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2,"max_response_bytes":65536},"controller":{"poll_interval_milliseconds":250,"initial_error_backoff_milliseconds":100,"maximum_error_backoff_milliseconds":200,"shutdown_grace_seconds":2,"shutdown_abort_wait_seconds":1,"max_consecutive_errors":100},"health":{"listen_address":"127.0.0.1:${health_port}","allow_non_loopback":false}}
EOF
  chmod 0600 "$temporary/${config_name}.json"
}

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$temporary/github-app.key" 2>/dev/null
chmod 0600 "$temporary/github-app.key"
write_broker_config() {
  config_name="$1"
  server_certificate_name="$2"
  client_certificate_name="$3"
  listen_port="$4"
  cat > "$temporary/${config_name}.json" <<EOF
{"schema_version":"2.0.0","listen_address":"127.0.0.1:${listen_port}","maximum_concurrent_requests":2,"server_tls":{"certificate_file":"$temporary/${server_certificate_name}.crt","private_key_file":"$temporary/${server_certificate_name}.key","client_ca_file":"$temporary/ca.crt","workload_identity_file":"$temporary/workload-identities.json","lifecycle":{"reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5}},"control_plane":{"base_url":"https://localhost:${api_port}","certificate_file":"$temporary/${client_certificate_name}.crt","private_key_file":"$temporary/${client_certificate_name}.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$broker_uri","request_timeout_seconds":2,"lifecycle":{"reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5}},"signing":{"adapter":"development_rsa_file","development_key_file":"$temporary/github-app.key"},"github":{"api_base_url":"${github_api_base_url}","api_version":"2022-11-28","allow_plaintext_loopback":${github_allow_plaintext_loopback},"request_timeout_seconds":2,"app_client_id":"123456","repositories":[{"integration_id":"github-local","repository_id":"${signer_repository_id}","installation_id":123456,"provider_repository_id":654321},{"integration_id":"github-local","repository_id":"example/service-traffic","installation_id":123456,"provider_repository_id":654321}]}}
EOF
  chmod 0600 "$temporary/${config_name}.json"
}

write_collector_config() {
  config_name="$1"
  certificate_name="$2"
  replica_broker_port="$3"
  health_port="$4"
  cat > "$temporary/${config_name}.json" <<EOF
{"schema_version":"1.0.0","control_plane":{"base_url":"https://localhost:${api_port}","expected_organization_id":"$organization","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"$temporary/${certificate_name}.crt","private_key_file":"$temporary/${certificate_name}.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$collector_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2},"credential_broker":{"base_url":"https://localhost:${replica_broker_port}","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"$temporary/${certificate_name}.crt","private_key_file":"$temporary/${certificate_name}.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$collector_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2},"github":{"base_url":"https://api.github.com","allow_plaintext_loopback":false,"request_timeout_seconds":2,"repositories":[{"integration_id":"github-local","repository_id":"example/service-traffic","owner":"example","name":"service-traffic"}]},"runner":{"poll_interval_milliseconds":250,"initial_error_backoff_milliseconds":100,"maximum_error_backoff_milliseconds":200,"max_consecutive_errors":100},"health":{"listen_address":"127.0.0.1:${health_port}","allow_non_loopback":false}}
EOF
  chmod 0600 "$temporary/${config_name}.json"
}

probe_broker() {
  replica_port="$1"
  certificate_name="$2"
  "$temporary/collector-broker-probe" --endpoint "https://localhost:${replica_port}/v1/collector-repository-credentials" \
    --certificate "$temporary/${certificate_name}.crt" --private-key "$temporary/${certificate_name}.key" \
    --server-ca "$temporary/ca.crt" --server-name localhost --organization "$organization" \
    --collector repository-collector-001
}

api_broker_status() {
  certificate_name="$1"
  curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$temporary/ca.crt" \
    --cert "$temporary/${certificate_name}.crt" --key "$temporary/${certificate_name}.key" \
    -H 'Content-Type: application/json' --data '{}' \
    "https://localhost:${api_port}/v1/credential-broker/collector-authorizations" || true
}

wait_health_status() {
  replica_health_port="$1"
  expected_status="$2"
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    observed_status="$(curl --silent --output /dev/null --write-out '%{http_code}' \
      "http://127.0.0.1:${replica_health_port}/readyz" || true)"
    if [ "$observed_status" = "$expected_status" ]; then return 0; fi
    sleep 1
  done
  return 1
}

write_controller_config controller controller "$controller_health_port"
write_controller_config controller-b controller-b "$controller_b_health_port"
write_broker_config broker broker-server broker-client "$broker_port"
write_broker_config broker-b broker-server-b broker-client-b "$broker_b_port"
write_collector_config collector collector "$broker_port" "$collector_health_port"
write_collector_config collector-b collector-b "$broker_b_port" "$collector_b_health_port"

progress long-running-services
"$temporary/pqcscan-collector-broker" run --config "$temporary/broker.json" > "$temporary/broker.log" 2>&1 &
broker_pid=$!
"$temporary/pqcscan-collector-broker" run --config "$temporary/broker-b.json" > "$temporary/broker-b.log" 2>&1 &
broker_b_pid=$!

"$temporary/pqcscan-controller" run --config "$temporary/controller.json" > "$temporary/controller.log" 2>&1 &
controller_pid=$!
"$temporary/pqcscan-controller" run --config "$temporary/controller-b.json" > "$temporary/controller-b.log" 2>&1 &
controller_b_pid=$!
"$temporary/pqcscan-collector" run --config "$temporary/collector.json" > "$temporary/collector.log" 2>&1 &
collector_pid=$!
"$temporary/pqcscan-collector" run --config "$temporary/collector-b.json" > "$temporary/collector-b.log" 2>&1 &
collector_b_pid=$!
sleep 3
for service in "$api_pid" "$broker_pid" "$broker_b_pid" "$controller_pid" "$controller_b_pid" "$collector_pid" "$collector_b_pid"; do
  if ! kill -0 "$service" >/dev/null 2>&1; then
    printf 'a real service exited during authenticated traffic\n' >&2
    exit 1
  fi
done
if ! jq -e 'select(.event == "no_transition" and .level == "info")' "$temporary/controller.log" >/dev/null || \
  ! jq -e 'select(.event == "no_transition" and .level == "info")' "$temporary/controller-b.log" >/dev/null; then
  printf 'both controller replicas did not complete authenticated no-work cycles\n' >&2
  exit 1
fi
for port in "$controller_health_port" "$controller_b_health_port" "$collector_health_port" "$collector_b_health_port"; do
  curl --fail --silent "http://127.0.0.1:${port}/readyz" >/dev/null
done
if [ "$(probe_broker "$broker_port" collector)" != "broker_mtls_authorization_denied" ] || \
  [ "$(probe_broker "$broker_b_port" collector-b)" != "broker_mtls_authorization_denied" ]; then
  printf 'both broker replicas did not preserve the exact closed authorization path\n' >&2
  exit 1
fi

progress replica-drift-b
controller_b_fingerprint="$(fingerprint "$temporary/controller-b.crt")"
collector_b_fingerprint="$(fingerprint "$temporary/collector-b.crt")"
broker_b_fingerprint="$(fingerprint "$temporary/broker-client-b.crt")"
controller_c_fingerprint="$(fingerprint "$temporary/controller-c.crt")"
collector_c_fingerprint="$(fingerprint "$temporary/collector-c.crt")"
broker_c_fingerprint="$(fingerprint "$temporary/broker-client-c.crt")"
write_enrollment_plan \
  "[\"$temporary/controller.crt\",\"$temporary/controller-c.crt\"]" \
  "[\"$temporary/collector.crt\",\"$temporary/collector-c.crt\"]" \
  "[\"$temporary/broker-client.crt\",\"$temporary/broker-client-c.crt\"]"
if ! wait_enrollment_pair "$controller_b_fingerprint" "$controller_c_fingerprint" \
  "$collector_b_fingerprint" "$collector_c_fingerprint" "$broker_b_fingerprint" "$broker_c_fingerprint"; then
  printf 'replica B enrollment drift was not published atomically\n' >&2
  exit 1
fi
sleep 2
if ! wait_health_status "$controller_b_health_port" 503 || ! wait_health_status "$collector_b_health_port" 503; then
  printf 'stale controller or collector replica B did not fail readiness closed\n' >&2
  exit 1
fi
if ! wait_health_status "$controller_health_port" 200 || ! wait_health_status "$collector_health_port" 200; then
  printf 'current replica A lost readiness during replica B drift\n' >&2
  exit 1
fi
if [ "$(api_broker_status broker-client-b)" != "401" ]; then
  printf 'stale broker replica B client identity retained control-plane authority\n' >&2
  exit 1
fi
if [ "$(api_broker_status broker-client)" != "400" ] || \
  [ "$(probe_broker "$broker_port" collector)" != "broker_mtls_authorization_denied" ] || \
  [ "$(probe_broker "$broker_b_port" collector)" != "broker_mtls_authorization_denied" ]; then
  printf 'current broker replica A did not preserve service during replica B drift\n' >&2
  exit 1
fi
if ! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/controller-b.log" >/dev/null || \
  ! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/collector-b.log" >/dev/null; then
  printf 'stale replica B did not emit closed lifecycle failure events\n' >&2
  exit 1
fi

progress rolling-replace-b
stop_process "$collector_b_pid"; collector_b_pid=""
stop_process "$controller_b_pid"; controller_b_pid=""
stop_process "$broker_b_pid"; broker_b_pid=""
write_controller_config controller-b controller-c "$controller_b_health_port"
write_broker_config broker-b broker-server-c broker-client-c "$broker_b_port"
write_collector_config collector-b collector-c "$broker_b_port" "$collector_b_health_port"
"$temporary/pqcscan-collector-broker" run --config "$temporary/broker-b.json" >> "$temporary/broker-b.log" 2>&1 &
broker_b_pid=$!
"$temporary/pqcscan-controller" run --config "$temporary/controller-b.json" >> "$temporary/controller-b.log" 2>&1 &
controller_b_pid=$!
"$temporary/pqcscan-collector" run --config "$temporary/collector-b.json" >> "$temporary/collector-b.log" 2>&1 &
collector_b_pid=$!
if ! wait_health_status "$controller_b_health_port" 200 || ! wait_health_status "$collector_b_health_port" 200; then
  printf 'replacement replica B did not recover readiness\n' >&2
  exit 1
fi
if [ "$(probe_broker "$broker_b_port" collector-c)" != "broker_mtls_authorization_denied" ]; then
  printf 'replacement broker replica B did not recover exact authorization behavior\n' >&2
  exit 1
fi
if [ "$(api_broker_status broker-client-c)" != "400" ]; then
  printf 'replacement broker replica B did not recover control-plane mTLS authority\n' >&2
  exit 1
fi

progress replica-drift-a
controller_a_fingerprint="$(fingerprint "$temporary/controller.crt")"
collector_a_fingerprint="$(fingerprint "$temporary/collector.crt")"
broker_a_fingerprint="$(fingerprint "$temporary/broker-client.crt")"
controller_d_fingerprint="$(fingerprint "$temporary/controller-d.crt")"
collector_d_fingerprint="$(fingerprint "$temporary/collector-d.crt")"
broker_d_fingerprint="$(fingerprint "$temporary/broker-client-d.crt")"
write_enrollment_plan \
  "[\"$temporary/controller-c.crt\",\"$temporary/controller-d.crt\"]" \
  "[\"$temporary/collector-c.crt\",\"$temporary/collector-d.crt\"]" \
  "[\"$temporary/broker-client-c.crt\",\"$temporary/broker-client-d.crt\"]"
if ! wait_enrollment_pair "$controller_a_fingerprint" "$controller_d_fingerprint" \
  "$collector_a_fingerprint" "$collector_d_fingerprint" "$broker_a_fingerprint" "$broker_d_fingerprint"; then
  printf 'replica A enrollment drift was not published atomically\n' >&2
  exit 1
fi
sleep 2
if ! wait_health_status "$controller_health_port" 503 || ! wait_health_status "$collector_health_port" 503; then
  printf 'stale controller or collector replica A did not fail readiness closed\n' >&2
  exit 1
fi
if ! wait_health_status "$controller_b_health_port" 200 || ! wait_health_status "$collector_b_health_port" 200; then
  printf 'current replica B lost readiness during replica A drift\n' >&2
  exit 1
fi
if [ "$(api_broker_status broker-client)" != "401" ]; then
  printf 'stale broker replica A client identity retained control-plane authority\n' >&2
  exit 1
fi
if [ "$(api_broker_status broker-client-c)" != "400" ] || \
  [ "$(probe_broker "$broker_b_port" collector-c)" != "broker_mtls_authorization_denied" ] || \
  [ "$(probe_broker "$broker_port" collector-c)" != "broker_mtls_authorization_denied" ]; then
  printf 'current broker replica B did not preserve service during replica A drift\n' >&2
  exit 1
fi

progress rolling-replace-a
stop_process "$collector_pid"; collector_pid=""
stop_process "$controller_pid"; controller_pid=""
stop_process "$broker_pid"; broker_pid=""
write_controller_config controller controller-d "$controller_health_port"
write_broker_config broker broker-server-d broker-client-d "$broker_port"
write_collector_config collector collector-d "$broker_port" "$collector_health_port"
"$temporary/pqcscan-collector-broker" run --config "$temporary/broker.json" >> "$temporary/broker.log" 2>&1 &
broker_pid=$!
"$temporary/pqcscan-controller" run --config "$temporary/controller.json" >> "$temporary/controller.log" 2>&1 &
controller_pid=$!
"$temporary/pqcscan-collector" run --config "$temporary/collector.json" >> "$temporary/collector.log" 2>&1 &
collector_pid=$!
if ! wait_health_status "$controller_health_port" 200 || ! wait_health_status "$collector_health_port" 200; then
  printf 'replacement replica A did not recover readiness\n' >&2
  exit 1
fi
if [ "$(probe_broker "$broker_port" collector-d)" != "broker_mtls_authorization_denied" ]; then
  printf 'replacement broker replica A did not recover exact authorization behavior\n' >&2
  exit 1
fi
if [ "$(api_broker_status broker-client-d)" != "400" ]; then
  printf 'replacement broker replica A did not recover control-plane mTLS authority\n' >&2
  exit 1
fi
for service in "$broker_pid" "$broker_b_pid" "$controller_pid" "$controller_b_pid" "$collector_pid" "$collector_b_pid"; do
  if ! kill -0 "$service" >/dev/null 2>&1; then
    printf 'a replacement replica exited during the rolling cycle\n' >&2
    exit 1
  fi
done

progress role-confusion
collector_status="$(curl --silent --output "$temporary/collector-broker-response.json" --write-out '%{http_code}' \
  --cacert "$temporary/ca.crt" --cert "$temporary/collector-d.crt" --key "$temporary/collector-d.key" \
  -H 'Content-Type: application/json' --data '{}' "https://localhost:${broker_port}/v1/collector-repository-credentials")"
controller_status="$(curl --silent --output "$temporary/controller-broker-response.json" --write-out '%{http_code}' \
  --cacert "$temporary/ca.crt" --cert "$temporary/controller-d.crt" --key "$temporary/controller-d.key" \
  -H 'Content-Type: application/json' --data '{}' "https://localhost:${broker_port}/v1/collector-repository-credentials")"
if [ "$collector_status" != "400" ] || [ "$controller_status" != "401" ]; then
  printf 'broker did not distinguish enrolled collector from cross-role controller\n' >&2
  exit 1
fi

progress authorized-signer-recovery
stop_process "$collector_b_pid"; collector_b_pid=""
stop_process "$collector_pid"; collector_pid=""
"$temporary/authorized-signer-fixture" --organization "$organization" \
  --collector repository-collector-001 --fixture-id "$signer_fixture_id" \
  --output "$temporary/signer-authority.json" > "$temporary/signer-fixture.log"
jq -n --slurpfile authority "$temporary/signer-authority.json" \
  '{schema_version:"1.0.0",authority:$authority[0]}' > "$temporary/signer-request.json"
jq '.authority.run_id="run-00000000000000000000000000000000"' \
  "$temporary/signer-request.json" > "$temporary/signer-unauthorized-request.json"
chmod 0600 "$temporary/signer-request.json" "$temporary/signer-unauthorized-request.json"

"$temporary/github-token-denial-server" --listen "127.0.0.1:${provider_denial_port}" > "$temporary/provider.log" 2>&1 &
provider_pid=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if curl --fail --silent "http://127.0.0.1:${provider_denial_port}/count" >/dev/null 2>&1; then break; fi
  sleep 1
done
if ! curl --fail --silent "http://127.0.0.1:${provider_denial_port}/count" >/dev/null; then
  printf 'provider denial server did not become ready\n' >&2
  exit 1
fi

github_api_base_url="http://127.0.0.1:${provider_denial_port}"
github_allow_plaintext_loopback=true
stop_process "$broker_pid"; broker_pid=""
write_broker_config broker broker-server-d broker-client-d "$broker_port"
"$temporary/pqcscan-collector-broker" run --config "$temporary/broker.json" >> "$temporary/broker.log" 2>&1 &
broker_pid=$!
sleep 1
if ! kill -0 "$broker_pid" >/dev/null 2>&1; then
  printf 'authorized signer broker did not remain running\n' >&2
  exit 1
fi

provider_count() {
  curl --fail --silent "http://127.0.0.1:${provider_denial_port}/count" | jq -r '.requests'
}

signer_request() {
  request_file="$1"
  response_file="$2"
  curl --silent --output "$response_file" --write-out '%{http_code}' --cacert "$temporary/ca.crt" \
    --cert "$temporary/collector-d.crt" --key "$temporary/collector-d.key" \
    -H 'Content-Type: application/json' --data-binary "@$request_file" \
    "https://localhost:${broker_port}/v1/collector-repository-credentials"
}

if [ "$(signer_request "$temporary/signer-unauthorized-request.json" "$temporary/signer-unauthorized-response.json")" != "403" ] || \
  ! jq -e 'keys == ["error"] and .error == "not_authorized"' "$temporary/signer-unauthorized-response.json" >/dev/null || \
  [ "$(provider_count)" != "0" ]; then
  printf 'ungoverned signer request reached signing or provider authority\n' >&2
  exit 1
fi

if [ "$(signer_request "$temporary/signer-request.json" "$temporary/signer-baseline-response.json")" != "502" ] || \
  ! jq -e 'keys == ["error"] and .error == "issuer_unavailable"' "$temporary/signer-baseline-response.json" >/dev/null || \
  [ "$(provider_count)" != "1" ]; then
  printf 'authorized request did not reach signer and closed provider denial\n' >&2
  exit 1
fi

cp "$temporary/github-app.key" "$temporary/github-app.key.backup"
chmod 0600 "$temporary/github-app.key.backup"
rm "$temporary/github-app.key"
if [ "$(signer_request "$temporary/signer-request.json" "$temporary/signer-missing-response.json")" != "502" ] || \
  ! jq -e 'keys == ["error"] and .error == "issuer_unavailable"' "$temporary/signer-missing-response.json" >/dev/null || \
  [ "$(provider_count)" != "1" ]; then
  printf 'missing signer did not fail closed before provider access\n' >&2
  exit 1
fi

mv "$temporary/github-app.key.backup" "$temporary/github-app.key"
if [ "$(signer_request "$temporary/signer-request.json" "$temporary/signer-restored-response.json")" != "502" ] || \
  [ "$(provider_count)" != "2" ]; then
  printf 'restored signer did not recover on the next authorized request\n' >&2
  exit 1
fi

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$temporary/github-app.key.next" 2>/dev/null
chmod 0600 "$temporary/github-app.key.next"
mv "$temporary/github-app.key.next" "$temporary/github-app.key"
if [ "$(signer_request "$temporary/signer-request.json" "$temporary/signer-rotated-response.json")" != "502" ] || \
  [ "$(provider_count)" != "3" ] || ! kill -0 "$broker_pid" >/dev/null 2>&1; then
  printf 'rotated signer did not recover without broker restart\n' >&2
  exit 1
fi

signer_run_id="$(jq -r '.run_id' "$temporary/signer-authority.json")"
signer_scope_id="$(jq -r '.scope_id' "$temporary/signer-authority.json")"
jq -n --arg scope "$signer_scope_id" \
  '{schema_version:"1.0.0",coverage:{scope_id:$scope,state:"FAILED",expected_targets:1,observed_targets:0,failure_code:"RUNNER_UNAVAILABLE"}}' \
  > "$temporary/signer-outcome.json"
chmod 0600 "$temporary/signer-outcome.json"
signer_outcome_status="$(curl --silent --output "$temporary/signer-outcome-response.json" --write-out '%{http_code}' \
  --cacert "$temporary/ca.crt" --cert "$temporary/collector-d.crt" --key "$temporary/collector-d.key" \
  -H 'Content-Type: application/json' --data-binary "@$temporary/signer-outcome.json" \
  "https://localhost:${api_port}/v1/collector/runs/${signer_run_id}/outcomes")"
if [ "$signer_outcome_status" != "204" ]; then
  printf 'authorized signer fixture run did not close safely\n' >&2
  exit 1
fi

"$temporary/pqcscan-collector" run --config "$temporary/collector.json" >> "$temporary/collector.log" 2>&1 &
collector_pid=$!
"$temporary/pqcscan-collector" run --config "$temporary/collector-b.json" >> "$temporary/collector-b.log" 2>&1 &
collector_b_pid=$!
if ! wait_health_status "$collector_health_port" 200 || ! wait_health_status "$collector_b_health_port" 200; then
  printf 'collector replicas did not recover after signer fixture closure\n' >&2
  exit 1
fi
sleep 1
if [ "$(provider_count)" != "3" ]; then
  printf 'collector restart caused unauthorized provider access\n' >&2
  exit 1
fi

progress postgres-outage
docker compose stop postgres >/dev/null
postgres_interrupted=true
if ! curl --fail --silent --cacert "$temporary/ca.crt" "https://localhost:${api_port}/livez" >/dev/null; then
	printf 'API liveness did not remain available during database outage\n' >&2
	exit 1
fi
for attempt in 1 2 3 4 5 6 7 8 9 10; do
	api_status="$(curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$temporary/ca.crt" "https://localhost:${api_port}/readyz" || true)"
	controller_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${controller_health_port}/readyz" || true)"
	controller_b_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${controller_b_health_port}/readyz" || true)"
	collector_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${collector_health_port}/readyz" || true)"
	collector_b_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${collector_b_health_port}/readyz" || true)"
	if [ "$api_status" = "503" ] && [ "$controller_status" = "503" ] && [ "$controller_b_status" = "503" ] && \
	  [ "$collector_status" = "503" ] && [ "$collector_b_status" = "503" ]; then break; fi
	sleep 1
done
if [ "$api_status" != "503" ] || [ "$controller_status" != "503" ] || [ "$controller_b_status" != "503" ] || \
  [ "$collector_status" != "503" ] || [ "$collector_b_status" != "503" ]; then
	printf 'dependency outage was not reflected in API/controller/collector replica readiness: %s/%s/%s/%s/%s\n' \
		"$api_status" "$controller_status" "$controller_b_status" "$collector_status" "$collector_b_status" >&2
	exit 1
fi
for service in "$api_pid" "$broker_pid" "$broker_b_pid" "$controller_pid" "$controller_b_pid" "$collector_pid" "$collector_b_pid"; do
	if ! kill -0 "$service" >/dev/null 2>&1; then
		printf 'a service exited instead of applying bounded dependency backoff\n' >&2
		exit 1
	fi
done

progress postgres-recovery
docker compose up -d postgres >/dev/null
postgres_interrupted=false
for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
	api_status="$(curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$temporary/ca.crt" "https://localhost:${api_port}/readyz" || true)"
	controller_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${controller_health_port}/readyz" || true)"
	controller_b_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${controller_b_health_port}/readyz" || true)"
	collector_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${collector_health_port}/readyz" || true)"
	collector_b_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${collector_b_health_port}/readyz" || true)"
	if [ "$api_status" = "200" ] && [ "$controller_status" = "200" ] && [ "$controller_b_status" = "200" ] && \
	  [ "$collector_status" = "200" ] && [ "$collector_b_status" = "200" ]; then break; fi
	sleep 1
done
if [ "$api_status" != "200" ] || [ "$controller_status" != "200" ] || [ "$controller_b_status" != "200" ] || \
  [ "$collector_status" != "200" ] || [ "$collector_b_status" != "200" ]; then
	printf 'replica readiness did not recover after PostgreSQL restart: %s/%s/%s/%s/%s\n' \
		"$api_status" "$controller_status" "$controller_b_status" "$collector_status" "$collector_b_status" >&2
	exit 1
fi
if ! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/controller.log" >/dev/null || \
	! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/controller-b.log" >/dev/null || \
	! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/collector.log" >/dev/null || \
	! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/collector-b.log" >/dev/null; then
	printf 'dependency loss did not emit closed controller and collector lifecycle events\n' >&2
	exit 1
fi
if ! tail -n 10 "$temporary/controller.log" | jq -e 'select(.event == "no_transition")' >/dev/null || \
	! tail -n 10 "$temporary/controller-b.log" | jq -e 'select(.event == "no_transition")' >/dev/null || \
	! tail -n 10 "$temporary/collector.log" | jq -e 'select(.event == "no_run")' >/dev/null || \
	! tail -n 10 "$temporary/collector-b.log" | jq -e 'select(.event == "no_run")' >/dev/null; then
	printf 'services did not resume authenticated no-work cycles after recovery\n' >&2
	exit 1
fi

progress secret-safety
if grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-service-traffic-user-token|eyJ[A-Za-z0-9_-]*\.|ghs_[A-Za-z0-9]' \
  "$temporary/api.log" "$temporary/broker.log" "$temporary/broker-b.log" \
  "$temporary/controller.log" "$temporary/controller-b.log" "$temporary/collector.log" "$temporary/collector-b.log" \
  "$temporary/provider.log" "$temporary/signer-fixture.log" \
  "$temporary/signer-unauthorized-response.json" "$temporary/signer-baseline-response.json" \
  "$temporary/signer-missing-response.json" "$temporary/signer-restored-response.json" \
  "$temporary/signer-rotated-response.json" "$temporary/signer-outcome-response.json" \
  "$temporary/collector-broker-response.json" "$temporary/controller-broker-response.json" >/dev/null 2>&1; then
  printf 'service output exposed private or bearer material\n' >&2
  exit 1
fi

progress shutdown
stop_process "$collector_b_pid"; collector_b_pid=""
stop_process "$collector_pid"; collector_pid=""
stop_process "$controller_b_pid"; controller_b_pid=""
stop_process "$controller_pid"; controller_pid=""
stop_process "$broker_b_pid"; broker_b_pid=""
stop_process "$broker_pid"; broker_pid=""
stop_process "$api_pid"; api_pid=""
stop_process "$projector_pid"; projector_pid=""
printf 'Authenticated signer recovery, two-replica rolling restart, drift closure, database recovery, and service traffic passed\n'
