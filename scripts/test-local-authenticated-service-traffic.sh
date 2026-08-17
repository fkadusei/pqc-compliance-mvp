#!/bin/sh
set -eu

temporary="$(mktemp -d)"
organization="service-traffic-org"
controller_uri="spiffe://pqcscan.example/organizations/${organization}/discovery-controllers/discovery-controller-001"
collector_uri="spiffe://pqcscan.example/organizations/${organization}/repository-collectors/repository-collector-001"
broker_uri="spiffe://pqcscan.example/organizations/${organization}/credential-brokers/credential-broker-001"
api_port=18443
broker_port=18444
controller_health_port=19091
collector_health_port=19092
phase=preflight
api_pid=""
broker_pid=""
controller_pid=""
collector_pid=""
projector_pid=""
postgres_interrupted=false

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
  stop_process "$collector_pid"
  stop_process "$controller_pid"
  stop_process "$broker_pid"
  stop_process "$api_pid"
  stop_process "$projector_pid"
	if [ "$postgres_interrupted" = true ]; then
		docker compose up -d postgres >/dev/null 2>&1 || true
	fi
  if [ "$status" -ne 0 ]; then
    for log in api broker controller collector projector; do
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

for port in "$api_port" "$broker_port" "$controller_health_port" "$collector_health_port"; do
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
issue_server api-server
issue_server broker-server
chmod 0600 "$temporary/ca.key"

cat > "$temporary/enrollment-plan.json" <<EOF
{"schema_version":"1.0.0","trust_domain":"pqcscan.example","entries":[
  {"spiffe_id":"$controller_uri","certificate_files":["$temporary/controller.crt"]},
  {"spiffe_id":"$collector_uri","certificate_files":["$temporary/collector.crt"]},
  {"spiffe_id":"$broker_uri","certificate_files":["$temporary/broker-client.crt"]}
]}
EOF
chmod 0600 "$temporary/enrollment-plan.json"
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

cat > "$temporary/controller.json" <<EOF
{"schema_version":"1.0.0","control_plane":{"base_url":"https://localhost:${api_port}","expected_organization_id":"$organization","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"$temporary/controller.crt","private_key_file":"$temporary/controller.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$controller_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2,"max_response_bytes":65536},"controller":{"poll_interval_milliseconds":250,"initial_error_backoff_milliseconds":100,"maximum_error_backoff_milliseconds":200,"shutdown_grace_seconds":2,"shutdown_abort_wait_seconds":1,"max_consecutive_errors":100},"health":{"listen_address":"127.0.0.1:${controller_health_port}","allow_non_loopback":false}}
EOF
chmod 0600 "$temporary/controller.json"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$temporary/github-app.key" 2>/dev/null
chmod 0600 "$temporary/github-app.key"
cat > "$temporary/broker.json" <<EOF
{"schema_version":"1.0.0","listen_address":"127.0.0.1:${broker_port}","maximum_concurrent_requests":2,"server_tls":{"certificate_file":"$temporary/broker-server.crt","private_key_file":"$temporary/broker-server.key","client_ca_file":"$temporary/ca.crt","workload_identity_file":"$temporary/workload-identities.json","lifecycle":{"reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5}},"control_plane":{"base_url":"https://localhost:${api_port}","certificate_file":"$temporary/broker-client.crt","private_key_file":"$temporary/broker-client.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$broker_uri","request_timeout_seconds":2,"lifecycle":{"reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5}},"signing":{"adapter":"development_rsa_file","development_key_file":"$temporary/github-app.key"},"github":{"api_base_url":"https://api.github.com","api_version":"2022-11-28","allow_plaintext_loopback":false,"request_timeout_seconds":2,"app_client_id":"123456","repositories":[{"integration_id":"github-local","repository_id":"example/service-traffic","installation_id":123456,"provider_repository_id":654321}]}}
EOF
chmod 0600 "$temporary/broker.json"

progress long-running-services
"$temporary/pqcscan-collector-broker" run --config "$temporary/broker.json" > "$temporary/broker.log" 2>&1 &
broker_pid=$!
sleep 1
if ! kill -0 "$broker_pid" >/dev/null 2>&1; then
  printf 'real collector broker did not remain running\n' >&2
  exit 1
fi

cat > "$temporary/collector.json" <<EOF
{"schema_version":"1.0.0","control_plane":{"base_url":"https://localhost:${api_port}","expected_organization_id":"$organization","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"$temporary/collector.crt","private_key_file":"$temporary/collector.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$collector_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2},"credential_broker":{"base_url":"https://localhost:${broker_port}","allow_plaintext_loopback":false,"authentication":"mtls","tls":{"certificate_file":"$temporary/collector.crt","private_key_file":"$temporary/collector.key","server_ca_file":"$temporary/ca.crt","server_name":"localhost","expected_spiffe_id":"$collector_uri","reload_interval_seconds":1,"refresh_before_seconds":60,"max_staleness_seconds":5},"request_timeout_seconds":2},"github":{"base_url":"https://api.github.com","allow_plaintext_loopback":false,"request_timeout_seconds":2,"repositories":[{"integration_id":"github-local","repository_id":"example/service-traffic","owner":"example","name":"service-traffic"}]},"runner":{"poll_interval_milliseconds":250,"initial_error_backoff_milliseconds":100,"maximum_error_backoff_milliseconds":200,"max_consecutive_errors":100},"health":{"listen_address":"127.0.0.1:${collector_health_port}","allow_non_loopback":false}}
EOF
chmod 0600 "$temporary/collector.json"

"$temporary/pqcscan-controller" run --config "$temporary/controller.json" > "$temporary/controller.log" 2>&1 &
controller_pid=$!
"$temporary/pqcscan-collector" run --config "$temporary/collector.json" > "$temporary/collector.log" 2>&1 &
collector_pid=$!
sleep 3
for service in "$api_pid" "$broker_pid" "$controller_pid" "$collector_pid"; do
  if ! kill -0 "$service" >/dev/null 2>&1; then
    printf 'a real service exited during authenticated traffic\n' >&2
    exit 1
  fi
done
if ! jq -e 'select(.event == "no_transition" and .level == "info")' "$temporary/controller.log" >/dev/null; then
  printf 'controller did not complete an authenticated no-work cycle\n' >&2
  exit 1
fi
curl --fail --silent "http://127.0.0.1:${controller_health_port}/readyz" >/dev/null
curl --fail --silent "http://127.0.0.1:${collector_health_port}/readyz" >/dev/null

progress role-confusion
collector_status="$(curl --silent --output "$temporary/collector-broker-response.json" --write-out '%{http_code}' \
  --cacert "$temporary/ca.crt" --cert "$temporary/collector.crt" --key "$temporary/collector.key" \
  -H 'Content-Type: application/json' --data '{}' "https://localhost:${broker_port}/v1/collector-repository-credentials")"
controller_status="$(curl --silent --output "$temporary/controller-broker-response.json" --write-out '%{http_code}' \
  --cacert "$temporary/ca.crt" --cert "$temporary/controller.crt" --key "$temporary/controller.key" \
  -H 'Content-Type: application/json' --data '{}' "https://localhost:${broker_port}/v1/collector-repository-credentials")"
if [ "$collector_status" != "400" ] || [ "$controller_status" != "401" ]; then
  printf 'broker did not distinguish enrolled collector from cross-role controller\n' >&2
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
	collector_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${collector_health_port}/readyz" || true)"
	if [ "$api_status" = "503" ] && [ "$controller_status" = "503" ] && [ "$collector_status" = "503" ]; then break; fi
	sleep 1
done
if [ "$api_status" != "503" ] || [ "$controller_status" != "503" ] || [ "$collector_status" != "503" ]; then
	printf 'dependency outage was not reflected in API/controller/collector readiness: %s/%s/%s\n' \
		"$api_status" "$controller_status" "$collector_status" >&2
	exit 1
fi
for service in "$api_pid" "$broker_pid" "$controller_pid" "$collector_pid"; do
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
	collector_status="$(curl --silent --output /dev/null --write-out '%{http_code}' "http://127.0.0.1:${collector_health_port}/readyz" || true)"
	if [ "$api_status" = "200" ] && [ "$controller_status" = "200" ] && [ "$collector_status" = "200" ]; then break; fi
	sleep 1
done
if [ "$api_status" != "200" ] || [ "$controller_status" != "200" ] || [ "$collector_status" != "200" ]; then
	printf 'service readiness did not recover after PostgreSQL restart: %s/%s/%s\n' \
		"$api_status" "$controller_status" "$collector_status" >&2
	exit 1
fi
if ! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/controller.log" >/dev/null ||
	! jq -e 'select(.event == "cycle_failed" and .level == "error")' "$temporary/collector.log" >/dev/null; then
	printf 'dependency loss did not emit closed controller and collector lifecycle events\n' >&2
	exit 1
fi
if ! tail -n 10 "$temporary/controller.log" | jq -e 'select(.event == "no_transition")' >/dev/null ||
	! tail -n 10 "$temporary/collector.log" | jq -e 'select(.event == "no_run")' >/dev/null; then
	printf 'services did not resume authenticated no-work cycles after recovery\n' >&2
	exit 1
fi

progress secret-safety
if grep -E 'BEGIN (RSA |EC |)PRIVATE KEY|local-service-traffic-user-token' \
  "$temporary/api.log" "$temporary/broker.log" "$temporary/controller.log" "$temporary/collector.log" \
  "$temporary/collector-broker-response.json" "$temporary/controller-broker-response.json" >/dev/null 2>&1; then
  printf 'service output exposed private or bearer material\n' >&2
  exit 1
fi

progress shutdown
stop_process "$collector_pid"; collector_pid=""
stop_process "$controller_pid"; controller_pid=""
stop_process "$broker_pid"; broker_pid=""
stop_process "$api_pid"; api_pid=""
stop_process "$projector_pid"; projector_pid=""
printf 'Authenticated long-running API, controller, collector, and broker traffic passed\n'
