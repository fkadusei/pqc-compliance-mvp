#!/usr/bin/env bash

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
STATE_ROOT="$REPOSITORY_ROOT/.local/manual-web"

ORGANIZATION_ID="${PQC_LOCAL_WEB_ORGANIZATION_ID:-pqcscan-local}"
ORGANIZATION_NAME="${PQC_LOCAL_WEB_ORGANIZATION_NAME:-PQCScan Local Manual Testing}"
ACCOUNT_ID="${PQC_LOCAL_WEB_ACCOUNT_ID:-local-admin}"
ADMIN_USERNAME="${PQC_LOCAL_WEB_USERNAME:-admin}"
ADMIN_SUBJECT="${PQC_LOCAL_WEB_SUBJECT:-local-admin-subject}"
PLATFORM_ACCOUNT_ID="${PQC_LOCAL_PLATFORM_ACCOUNT_ID:-local-platform-operator}"
PLATFORM_USERNAME="${PQC_LOCAL_PLATFORM_USERNAME:-platform.operator}"
PLATFORM_SUBJECT="${PQC_LOCAL_PLATFORM_SUBJECT:-local-platform-operator-subject}"

API_PORT="${PQC_LOCAL_WEB_API_PORT:-18080}"
WEB_PORT="${PQC_LOCAL_WEB_PORT:-8443}"
API_URL="http://127.0.0.1:${API_PORT}"
WEB_URL="https://127.0.0.1:${WEB_PORT}"

API_BINARY="$REPOSITORY_ROOT/bin/pqcscan-api"
WEB_BINARY="$REPOSITORY_ROOT/bin/pqcscan-web"
DB_BINARY="$REPOSITORY_ROOT/bin/pqcscan-db"
API_PID_FILE="$STATE_ROOT/api.pid"
WEB_PID_FILE="$STATE_ROOT/web.pid"
API_LOG_FILE="$STATE_ROOT/api.log"
WEB_LOG_FILE="$STATE_ROOT/web.log"
API_CREDENTIALS_FILE="$STATE_ROOT/api-credentials.json"
WEB_CONFIG_FILE="$STATE_ROOT/pqcscan-web.json"
ACTIVATION_FILE="$STATE_ROOT/local-admin.activation"
PLATFORM_ACTIVATION_FILE="$STATE_ROOT/local-platform-operator.activation"
CA_CERT_FILE="$STATE_ROOT/local-web-ca.pem"
SERVER_CERT_FILE="$STATE_ROOT/web-server.pem"
SERVER_KEY_FILE="$STATE_ROOT/web-server-key.pem"

STARTING=0
CONTROL_PLANE_TOKEN=""
PLATFORM_CONTROL_PLANE_TOKEN=""

usage() {
  cat <<'EOF'
Usage: ./scripts/start-local-web.sh [start|stop|status|activation|clear-activation|platform-activation|clear-platform-activation]

  start              Build and start the complete local evaluation web environment (default)
  stop               Stop only the API and web processes started by this script
  status             Show process state and manual-testing URLs
  activation         Copy the pending local-admin activation credential to the macOS clipboard
  clear-activation   Remove the exact activation file and clear the macOS clipboard
  platform-activation       Copy the separate platform-operator activation credential
  clear-platform-activation Remove the platform-operator activation file and clear the clipboard

Optional non-secret overrides:
  PQC_LOCAL_WEB_ORGANIZATION_ID
  PQC_LOCAL_WEB_ORGANIZATION_NAME
  PQC_LOCAL_WEB_ACCOUNT_ID
  PQC_LOCAL_WEB_USERNAME
  PQC_LOCAL_WEB_SUBJECT
  PQC_LOCAL_PLATFORM_ACCOUNT_ID
  PQC_LOCAL_PLATFORM_USERNAME
  PQC_LOCAL_PLATFORM_SUBJECT
  PQC_LOCAL_WEB_API_PORT       default 18080
  PQC_LOCAL_WEB_PORT           default 8443
EOF
}

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

file_mode() {
  stat -f '%Lp' "$1" 2>/dev/null || stat -c '%a' "$1" 2>/dev/null
}

require_private_file() {
  local path="$1"
  [[ -f "$path" && ! -L "$path" ]] || fail "$path must be a regular non-symlink file"
  local mode
  mode="$(file_mode "$path")"
  [[ "$mode" =~ ^[0-7]{3,4}$ ]] || fail "cannot determine permissions for $path"
  (( (8#$mode & 0077) == 0 )) || fail "$path must not be accessible by group or other users (use chmod 600)"
}

prepare_state_root() {
  if [[ -e "$STATE_ROOT" && ( ! -d "$STATE_ROOT" || -L "$STATE_ROOT" ) ]]; then
    fail "$STATE_ROOT must be a real directory"
  fi
  mkdir -p "$STATE_ROOT"
  chmod 700 "$STATE_ROOT"
}

resolve_command() {
  local name="$1"
  local fallback="${2:-}"
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
    return
  fi
  if [[ -n "$fallback" && -x "$fallback" ]]; then
    printf '%s\n' "$fallback"
    return
  fi
  fail "$name is required"
}

read_pid() {
  local path="$1"
  [[ -f "$path" && ! -L "$path" ]] || return 1
  local pid
  IFS= read -r pid < "$path" || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  printf '%s\n' "$pid"
}

owned_process_running() {
  local pid_file="$1"
  local expected_binary="$2"
  local pid command_line
  pid="$(read_pid "$pid_file")" || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  command_line="$(ps -p "$pid" -o command= 2>/dev/null || true)"
  [[ "$command_line" == *"$expected_binary"* ]]
}

stop_one() {
  local pid_file="$1"
  local expected_binary="$2"
  local label="$3"
  local pid=""
  if owned_process_running "$pid_file" "$expected_binary"; then
    pid="$(read_pid "$pid_file")"
    kill -TERM "$pid"
    for _ in {1..100}; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      printf 'error: %s process %s did not stop; no forced kill was used\n' "$label" "$pid" >&2
      return 1
    fi
    printf '%s stopped\n' "$label"
  fi
  rm -f -- "$pid_file"
}

stop_services() {
  local quiet="${1:-false}"
  local result=0
  stop_one "$WEB_PID_FILE" "$WEB_BINARY" "Local web" || result=1
  stop_one "$API_PID_FILE" "$API_BINARY" "Control-plane API" || result=1
  if [[ "$quiet" != "true" ]]; then
    printf 'PostgreSQL was left running so manual data and sessions are preserved.\n'
  fi
  return "$result"
}

port_is_busy() {
  local port="$1"
  lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null | grep -q .
}

wait_for_http() {
  local url="$1"
  local pid_file="$2"
  local expected_binary="$3"
  local ca_file="${4:-}"
  for _ in {1..120}; do
    owned_process_running "$pid_file" "$expected_binary" || return 1
    if [[ -n "$ca_file" ]]; then
      curl --silent --show-error --fail --cacert "$ca_file" --max-time 2 "$url" >/dev/null 2>&1 && return 0
    else
      curl --silent --show-error --fail --max-time 2 "$url" >/dev/null 2>&1 && return 0
    fi
    sleep 0.25
  done
  return 1
}

status() {
  local api_state="STOPPED"
  local web_state="STOPPED"
  owned_process_running "$API_PID_FILE" "$API_BINARY" && api_state="RUNNING"
  owned_process_running "$WEB_PID_FILE" "$WEB_BINARY" && web_state="RUNNING"
  printf 'Control-plane API: %s\n' "$api_state"
  printf 'Local web:         %s\n' "$web_state"
  printf 'Dashboard:         %s/\n' "$WEB_URL"
  printf 'Administration:    %s/admin\n' "$WEB_URL"
  printf 'Login:             %s/auth/login\n' "$WEB_URL"
  printf 'Activation:        %s/auth/local/activate\n' "$WEB_URL"
  [[ -f "$CA_CERT_FILE" && ! -L "$CA_CERT_FILE" ]] && printf 'Local browser CA:  %s\n' "$CA_CERT_FILE"
  [[ -f "$ACTIVATION_FILE" && ! -L "$ACTIVATION_FILE" ]] && printf 'Activation state:  protected credential is available; run %s activation\n' "$0"
  [[ -f "$PLATFORM_ACTIVATION_FILE" && ! -L "$PLATFORM_ACTIVATION_FILE" ]] && printf 'Platform activation: protected credential is available; run %s platform-activation\n' "$0"
  [[ "$api_state" == "RUNNING" && "$web_state" == "RUNNING" ]]
}

copy_activation() {
  prepare_state_root
  require_private_file "$ACTIVATION_FILE"
  command -v pbcopy >/dev/null 2>&1 || fail "pbcopy is required for clipboard-safe activation handoff"
  pbcopy < "$ACTIVATION_FILE"
  printf 'Activation credential copied to the clipboard without printing it.\n'
  printf 'Paste it at %s/auth/local/activate and then run: %s clear-activation\n' "$WEB_URL" "$0"
}

copy_platform_activation() {
  prepare_state_root
  require_private_file "$PLATFORM_ACTIVATION_FILE"
  command -v pbcopy >/dev/null 2>&1 || fail "pbcopy is required for clipboard-safe activation handoff"
  pbcopy < "$PLATFORM_ACTIVATION_FILE"
  printf 'Platform-operator activation credential copied without printing it.\n'
  printf 'Use username %s and paste it at %s/auth/local/activate?return_route=administration, then run: %s clear-platform-activation\n' "$PLATFORM_USERNAME" "$WEB_URL" "$0"
}

clear_activation() {
  prepare_state_root
  rm -f -- "$ACTIVATION_FILE"
  if command -v pbcopy >/dev/null 2>&1; then
    printf '' | pbcopy
  fi
  printf 'The exact local activation file was removed and the clipboard was cleared.\n'
}

clear_platform_activation() {
  prepare_state_root
  rm -f -- "$PLATFORM_ACTIVATION_FILE"
  if command -v pbcopy >/dev/null 2>&1; then
    printf '' | pbcopy
  fi
  printf 'The exact platform-operator activation file was removed and the clipboard was cleared.\n'
}

load_environment() {
  local environment_file="$REPOSITORY_ROOT/.env"
  require_private_file "$environment_file"
  # The repository-local .env is operator-owned protected configuration.
  # shellcheck disable=SC1090
  source "$environment_file"
  : "${PQC_POSTGRES_ADMIN_USER:?set PQC_POSTGRES_ADMIN_USER in .env}"
  : "${PQC_POSTGRES_ADMIN_PASSWORD:?set PQC_POSTGRES_ADMIN_PASSWORD in .env}"
  : "${PQC_POSTGRES_DB:?set PQC_POSTGRES_DB in .env}"
  : "${PQC_POSTGRES_PORT:?set PQC_POSTGRES_PORT in .env}"
  : "${PQC_POSTGRES_APP_PASSWORD:?set PQC_POSTGRES_APP_PASSWORD in .env}"
  [[ "$PQC_POSTGRES_ADMIN_USER" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || fail "PQC_POSTGRES_ADMIN_USER has an unsafe value"
  [[ "$PQC_POSTGRES_DB" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || fail "PQC_POSTGRES_DB has an unsafe value"
  [[ "$PQC_POSTGRES_PORT" =~ ^[0-9]{1,5}$ ]] || fail "PQC_POSTGRES_PORT must be a port number"
  (( PQC_POSTGRES_PORT >= 1 && PQC_POSTGRES_PORT <= 65535 )) || fail "PQC_POSTGRES_PORT is outside the valid range"
  [[ "$API_PORT" =~ ^[0-9]{1,5}$ && "$WEB_PORT" =~ ^[0-9]{1,5}$ ]] || fail "local web ports must be numeric"
  (( API_PORT >= 1024 && API_PORT <= 65535 && WEB_PORT >= 1024 && WEB_PORT <= 65535 && API_PORT != WEB_PORT )) || fail "local web ports must be distinct unprivileged ports"
  [[ "$PQC_POSTGRES_ADMIN_PASSWORD" =~ ^[A-Za-z0-9._~!@#%^+=,:-]+$ ]] || fail "PQC_POSTGRES_ADMIN_PASSWORD contains characters unsupported by this local DSN wrapper"
  [[ "$PQC_POSTGRES_APP_PASSWORD" =~ ^[A-Za-z0-9._~!@#%^+=,:-]+$ ]] || fail "PQC_POSTGRES_APP_PASSWORD contains characters unsupported by this local DSN wrapper"
  [[ "$ORGANIZATION_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$ ]] || fail "PQC_LOCAL_WEB_ORGANIZATION_ID is invalid"
  [[ "$ACCOUNT_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || fail "PQC_LOCAL_WEB_ACCOUNT_ID is invalid"
  [[ "$ADMIN_USERNAME" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || fail "PQC_LOCAL_WEB_USERNAME must be lowercase and identifier-safe"
  [[ "$ADMIN_SUBJECT" =~ ^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$ ]] || fail "PQC_LOCAL_WEB_SUBJECT is invalid"
  [[ "$PLATFORM_ACCOUNT_ID" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] || fail "PQC_LOCAL_PLATFORM_ACCOUNT_ID is invalid"
  [[ "$PLATFORM_USERNAME" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || fail "PQC_LOCAL_PLATFORM_USERNAME must be lowercase and identifier-safe"
  [[ "$PLATFORM_SUBJECT" =~ ^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$ ]] || fail "PQC_LOCAL_PLATFORM_SUBJECT is invalid"
  [[ "$PLATFORM_ACCOUNT_ID" != "$ACCOUNT_ID" && "$PLATFORM_USERNAME" != "$ADMIN_USERNAME" && "$PLATFORM_SUBJECT" != "$ADMIN_SUBJECT" ]] || fail "local organization and platform identities must be distinct"
  [[ "$ORGANIZATION_NAME" != *$'\n'* && "$ORGANIZATION_NAME" != *$'\r'* && ${#ORGANIZATION_NAME} -le 256 ]] || fail "PQC_LOCAL_WEB_ORGANIZATION_NAME is invalid"
}

generate_tls_material() {
  local openssl_binary="$1"
  local ca_key="$STATE_ROOT/local-web-ca-key.pem"
  local server_request="$STATE_ROOT/web-server.csr"
  local extension_file="$STATE_ROOT/web-server.ext"
  local serial_file="$STATE_ROOT/local-web-ca.srl"

  if [[ -f "$CA_CERT_FILE" && -f "$SERVER_CERT_FILE" && -f "$SERVER_KEY_FILE" ]] &&
    "$openssl_binary" x509 -checkend 86400 -noout -in "$SERVER_CERT_FILE" >/dev/null 2>&1 &&
    "$openssl_binary" verify -CAfile "$CA_CERT_FILE" "$SERVER_CERT_FILE" >/dev/null 2>&1; then
    return
  fi

  rm -f -- "$CA_CERT_FILE" "$SERVER_CERT_FILE" "$SERVER_KEY_FILE" "$ca_key" "$server_request" "$extension_file" "$serial_file"
  # The non-user-selectable evaluation generator follows the registered
  # browser-tls13-x509-v1 replacement boundary in internal/cryptoagility.
  "$openssl_binary" ecparam -name secp384r1 -genkey -noout -out "$ca_key"
  "$openssl_binary" req -new -x509 -sha384 -days 30 -key "$ca_key" -out "$CA_CERT_FILE" \
    -subj '/CN=PQCScan Local Manual Test CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
  "$openssl_binary" ecparam -name secp384r1 -genkey -noout -out "$SERVER_KEY_FILE"
  "$openssl_binary" req -new -sha384 -key "$SERVER_KEY_FILE" -out "$server_request" -subj '/CN=127.0.0.1' >/dev/null 2>&1
  cat > "$extension_file" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
  "$openssl_binary" x509 -req -sha384 -days 30 -in "$server_request" -CA "$CA_CERT_FILE" -CAkey "$ca_key" \
    -CAcreateserial -out "$SERVER_CERT_FILE" -extfile "$extension_file" >/dev/null 2>&1
  chmod 600 "$SERVER_KEY_FILE" "$SERVER_CERT_FILE" "$CA_CERT_FILE"
  rm -f -- "$ca_key" "$server_request" "$extension_file" "$serial_file"
}

write_api_credentials() {
  local token="$1"
  local platform_token="$2"
  local temporary="$API_CREDENTIALS_FILE.tmp"
  cat > "$temporary" <<EOF
{
  "credentials": [
    {
      "token": "$token",
      "organization_id": "$ORGANIZATION_ID",
      "subject": "local-web-control-plane",
      "principal_type": "user",
      "roles": ["organization-admin"]
    },
    {
      "token": "$platform_token",
      "organization_id": "",
      "subject": "local-web-platform-health",
      "principal_type": "platform-health-reader",
      "roles": ["platform-health-reader"]
    }
  ]
}
EOF
  chmod 600 "$temporary"
  mv -f -- "$temporary" "$API_CREDENTIALS_FILE"
}

write_web_config() {
  local temporary="$WEB_CONFIG_FILE.tmp"
  [[ "$REPOSITORY_ROOT" != *'"'* && "$REPOSITORY_ROOT" != *'\\'* ]] || fail "repository path cannot be safely encoded in local JSON"
  cat > "$temporary" <<EOF
{
  "schema_version": "1.1.0",
  "mode": "evaluation",
  "identity_profile": "local_password_evaluation_v1",
  "listen_address": "127.0.0.1:$WEB_PORT",
  "public_origin": "$WEB_URL",
  "static": {
    "directory": "$REPOSITORY_ROOT/web/dist/dashboard",
    "maximum_files": 512,
    "maximum_file_bytes": 4194304,
    "maximum_total_bytes": 16777216
  },
  "tls": {
    "certificate_file": "$SERVER_CERT_FILE",
    "private_key_file": "$SERVER_KEY_FILE"
  },
  "oidc": {},
  "control_plane": {
    "base_url": "$API_URL",
    "organization_id": "$ORGANIZATION_ID",
    "allow_plaintext_loopback": true,
    "request_timeout_seconds": 5,
    "maximum_body_bytes": 2097152
  },
  "governance": {},
  "local_identity": {
    "organization_id": "$ORGANIZATION_ID",
    "form_ttl_seconds": 300,
    "maximum_pending_forms": 32,
    "maximum_concurrent": 4
  },
  "session": {
    "intent_ttl_seconds": 0,
    "idle_ttl_seconds": 1800,
    "absolute_ttl_seconds": 28800,
    "maximum_pending_intents": 0,
    "maximum_custody_entries": 0
  }
}
EOF
  chmod 600 "$temporary"
  mv -f -- "$temporary" "$WEB_CONFIG_FILE"
}

ensure_local_admin() {
  local admin_dsn="$1"
  local status_json=""
  local state=""
  status_json="$(PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" local-admin-status \
    --organization-id "$ORGANIZATION_ID" --account-id "$ACCOUNT_ID" 2>/dev/null || true)"
  if [[ -n "$status_json" ]]; then
    state="$(printf '%s' "$status_json" | sed -n 's/.*"state":"\([A-Z_]*\)".*/\1/p')"
    [[ -n "$state" ]] || fail "existing local administrator status could not be parsed safely"
  fi
  case "$state" in
    "")
      rm -f -- "$ACTIVATION_FILE"
      PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" provision-local-admin \
        --organization-id "$ORGANIZATION_ID" --account-id "$ACCOUNT_ID" --username "$ADMIN_USERNAME" \
        --subject "$ADMIN_SUBJECT" --activation-output "$ACTIVATION_FILE" >/dev/null
      ;;
    PENDING_ACTIVATION)
      # Rotate the pending value so every start supplies a fresh bounded credential.
      rm -f -- "$ACTIVATION_FILE"
      PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" provision-local-admin \
        --organization-id "$ORGANIZATION_ID" --account-id "$ACCOUNT_ID" --username "$ADMIN_USERNAME" \
        --subject "$ADMIN_SUBJECT" --activation-output "$ACTIVATION_FILE" >/dev/null
      ;;
    ACTIVE)
      # Remove any already-consumed plaintext activation artifact from a prior run.
      rm -f -- "$ACTIVATION_FILE"
      ;;
    DISABLED|RECOVERY_PENDING|REMOVED)
      fail "local administrator $ACCOUNT_ID is $state; use the governed recovery/lifecycle workflow rather than an automatic reset"
      ;;
    *)
      fail "local administrator returned an unsupported state"
      ;;
  esac
}

ensure_local_platform_operator() {
  local admin_dsn="$1"
  local status_json=""
  local state=""
  status_json="$(PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" local-identity-status \
    --organization-id "$ORGANIZATION_ID" --account-id "$PLATFORM_ACCOUNT_ID" 2>/dev/null || true)"
  if [[ -n "$status_json" ]]; then
    [[ "$status_json" == *'"roles":["platform-operator"]'* ]] || fail "existing local platform identity does not have the exact platform-operator role"
    state="$(printf '%s' "$status_json" | sed -n 's/.*"state":"\([A-Z_]*\)".*/\1/p')"
    [[ -n "$state" ]] || fail "existing local platform-operator status could not be parsed safely"
  fi
  case "$state" in
    "")
      rm -f -- "$PLATFORM_ACTIVATION_FILE"
      PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" provision-local-platform-operator \
        --organization-id "$ORGANIZATION_ID" --account-id "$PLATFORM_ACCOUNT_ID" --username "$PLATFORM_USERNAME" \
        --subject "$PLATFORM_SUBJECT" --activation-output "$PLATFORM_ACTIVATION_FILE" >/dev/null
      ;;
    PENDING_ACTIVATION)
      rm -f -- "$PLATFORM_ACTIVATION_FILE"
      PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" provision-local-platform-operator \
        --organization-id "$ORGANIZATION_ID" --account-id "$PLATFORM_ACCOUNT_ID" --username "$PLATFORM_USERNAME" \
        --subject "$PLATFORM_SUBJECT" --activation-output "$PLATFORM_ACTIVATION_FILE" >/dev/null
      ;;
    ACTIVE)
      rm -f -- "$PLATFORM_ACTIVATION_FILE"
      ;;
    DISABLED|RECOVERY_PENDING|REMOVED)
      fail "local platform operator $PLATFORM_ACCOUNT_ID is $state; use the governed identity lifecycle rather than an automatic reset"
      ;;
    *)
      fail "local platform operator returned an unsupported state"
      ;;
  esac
}

on_start_error() {
  local line="$1"
  if (( STARTING == 1 )); then
    stop_services true >/dev/null 2>&1 || true
  fi
  CONTROL_PLANE_TOKEN=""
  PLATFORM_CONTROL_PLANE_TOKEN=""
  unset PQCSCAN_RESET_ADMIN_PASSWORD PQCSCAN_RESET_APP_PASSWORD 2>/dev/null || true
  printf 'Local web startup failed near line %s. Logs remain private under %s.\n' "$line" "$STATE_ROOT" >&2
}

start() {
  prepare_state_root
  if owned_process_running "$API_PID_FILE" "$API_BINARY" && owned_process_running "$WEB_PID_FILE" "$WEB_BINARY"; then
    printf 'The local web environment is already running.\n'
    status || true
    return
  fi

  STARTING=1
  trap 'on_start_error $LINENO' ERR
  stop_services true >/dev/null 2>&1 || true
  port_is_busy "$API_PORT" && fail "port $API_PORT is already used by a process not owned by this launcher"
  port_is_busy "$WEB_PORT" && fail "port $WEB_PORT is already used by a process not owned by this launcher"

  load_environment
  local docker_binary openssl_binary admin_dsn app_dsn
  docker_binary="$(resolve_command docker "$HOME/.docker/bin/docker")"
  openssl_binary="$(resolve_command openssl)"
  resolve_command curl >/dev/null
  resolve_command lsof >/dev/null
  resolve_command make >/dev/null

  cd "$REPOSITORY_ROOT"
  printf 'Starting PostgreSQL...\n'
  "$docker_binary" compose up -d postgres >/dev/null
  for _ in {1..120}; do
    "$docker_binary" compose exec -T postgres pg_isready --username "$PQC_POSTGRES_ADMIN_USER" --dbname "$PQC_POSTGRES_DB" >/dev/null 2>&1 && break
    sleep 0.25
  done
  "$docker_binary" compose exec -T postgres pg_isready --username "$PQC_POSTGRES_ADMIN_USER" --dbname "$PQC_POSTGRES_DB" >/dev/null 2>&1 || fail "PostgreSQL did not become ready"

  export PQCSCAN_RESET_ADMIN_PASSWORD="$PQC_POSTGRES_ADMIN_PASSWORD"
  export PQCSCAN_RESET_APP_PASSWORD="$PQC_POSTGRES_APP_PASSWORD"
  "$docker_binary" compose exec -T \
    -e PQCSCAN_RESET_ADMIN_PASSWORD \
    -e PQCSCAN_RESET_APP_PASSWORD \
    postgres psql --set=ON_ERROR_STOP=1 --username "$PQC_POSTGRES_ADMIN_USER" --dbname "$PQC_POSTGRES_DB" >/dev/null <<'SQL'
\getenv admin_password PQCSCAN_RESET_ADMIN_PASSWORD
\getenv app_password PQCSCAN_RESET_APP_PASSWORD
SELECT format('ALTER ROLE %I WITH PASSWORD %L', current_user, :'admin_password') \gexec
SELECT format(
  'ALTER ROLE pqcscan_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'app_password'
) WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pqcscan_app') \gexec
SELECT format(
  'CREATE ROLE pqcscan_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'app_password'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pqcscan_app') \gexec
SQL
  unset PQCSCAN_RESET_ADMIN_PASSWORD PQCSCAN_RESET_APP_PASSWORD

  admin_dsn="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=$PQC_POSTGRES_ADMIN_USER password=$PQC_POSTGRES_ADMIN_PASSWORD sslmode=disable"
  app_dsn="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=pqcscan_app password=$PQC_POSTGRES_APP_PASSWORD sslmode=disable"
  unset PQC_POSTGRES_ADMIN_PASSWORD PQC_POSTGRES_APP_PASSWORD

  printf 'Building the API, database tool, and web application...\n'
  make build-api build-db build-web
  PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" migrate >/dev/null
  PQC_POSTGRES_ADMIN_DSN="$admin_dsn" "$DB_BINARY" provision-organization \
    --id "$ORGANIZATION_ID" --name "$ORGANIZATION_NAME" >/dev/null
  ensure_local_admin "$admin_dsn"
  ensure_local_platform_operator "$admin_dsn"

  generate_tls_material "$openssl_binary"
  CONTROL_PLANE_TOKEN="$($openssl_binary rand -hex 32)"
  PLATFORM_CONTROL_PLANE_TOKEN="$($openssl_binary rand -hex 32)"
  [[ ${#CONTROL_PLANE_TOKEN} -eq 64 ]] || fail "control-plane credential generation failed"
  [[ ${#PLATFORM_CONTROL_PLANE_TOKEN} -eq 64 && "$PLATFORM_CONTROL_PLANE_TOKEN" != "$CONTROL_PLANE_TOKEN" ]] || fail "platform control-plane credential generation failed"
  write_api_credentials "$CONTROL_PLANE_TOKEN" "$PLATFORM_CONTROL_PLANE_TOKEN"
  write_web_config

  : > "$API_LOG_FILE"
  : > "$WEB_LOG_FILE"
  chmod 600 "$API_LOG_FILE" "$WEB_LOG_FILE"

  (
    export PQC_POSTGRES_APP_DSN="$app_dsn"
    export PQC_API_LISTEN="127.0.0.1:$API_PORT"
    export PQC_API_CREDENTIALS_FILE="$API_CREDENTIALS_FILE"
    exec nohup "$API_BINARY"
  ) >"$API_LOG_FILE" 2>&1 </dev/null &
  printf '%s\n' "$!" > "$API_PID_FILE"
  chmod 600 "$API_PID_FILE"
  wait_for_http "$API_URL/readyz" "$API_PID_FILE" "$API_BINARY" || fail "control-plane API did not become ready"

  (
    export PQC_WEB_POSTGRES_DSN="$app_dsn"
    export PQC_WEB_CONTROL_PLANE_BEARER="$CONTROL_PLANE_TOKEN"
    export PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER="$PLATFORM_CONTROL_PLANE_TOKEN"
    exec nohup "$WEB_BINARY" run --config "$WEB_CONFIG_FILE"
  ) >"$WEB_LOG_FILE" 2>&1 </dev/null &
  printf '%s\n' "$!" > "$WEB_PID_FILE"
  chmod 600 "$WEB_PID_FILE"
  CONTROL_PLANE_TOKEN=""
  PLATFORM_CONTROL_PLANE_TOKEN=""
  wait_for_http "$WEB_URL/readyz" "$WEB_PID_FILE" "$WEB_BINARY" "$CA_CERT_FILE" || fail "local web service did not become ready"

  STARTING=0
  trap - ERR
  printf '\nLocal evaluation web environment is ready.\n'
  status || true
  if [[ -f "$ACTIVATION_FILE" ]]; then
    printf '\nFirst login requires activation. Run: %s activation\n' "$0"
  else
    printf '\nSign in with username %s at %s/auth/login\n' "$ADMIN_USERNAME" "$WEB_URL"
  fi
  if [[ -f "$PLATFORM_ACTIVATION_FILE" ]]; then
    printf 'Platform health testing requires separate activation. Run: %s platform-activation\n' "$0"
  else
    printf 'For platform health, use a separate browser profile and sign in as %s at %s/auth/login?return_route=administration\n' "$PLATFORM_USERNAME" "$WEB_URL"
  fi
  printf 'If the browser does not trust the evaluation CA, use an isolated browser profile and review %s before trusting it.\n' "$CA_CERT_FILE"
}

umask 077
command="${1:-start}"
case "$command" in
  start)
    [[ $# -le 1 ]] || { usage >&2; exit 2; }
    start
    ;;
  stop)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    prepare_state_root
    stop_services
    ;;
  status)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    prepare_state_root
    status
    ;;
  activation)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    copy_activation
    ;;
  clear-activation)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    clear_activation
    ;;
  platform-activation)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    copy_platform_activation
    ;;
  clear-platform-activation)
    [[ $# -eq 1 ]] || { usage >&2; exit 2; }
    clear_platform_activation
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
