#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
STATE="$ROOT/.local/manual-production-recovery"
PID_FILE="$STATE/server.pid"; LOG_FILE="$STATE/server.log"; URL_FILE="$STATE/url"
usage(){ printf '%s\n' 'Usage: ./scripts/manual-production-recovery.sh [start|status|credentials|recovery|new-password|stop]'; }
running(){
  [[ -f "$PID_FILE" ]] || return 1
  local pid command_line
  pid="$(<"$PID_FILE")"; [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  command_line="$(ps -p "$pid" -o command= 2>/dev/null || true)"
  [[ "$command_line" == *recovery-manual-server* ]]
}
private_file(){ [[ -f "$1" && ! -L "$1" ]] || { echo 'protected file unavailable' >&2; exit 1; }; }
stop(){ if running; then kill "$(<"$PID_FILE")"; for _ in {1..100}; do running || break; sleep .05; done; fi; rm -rf "$STATE"; }
start(){
  running && { status; return; }
  rm -rf "$STATE"
  mkdir -p "$STATE/handoff"; chmod 700 "$STATE" "$STATE/handoff"
  umask 077
  openssl rand -hex 24 >"$STATE/actor-password"
  openssl rand -hex 24 >"$STATE/target-password"
  openssl rand -hex 24 >"$STATE/new-password"
  chmod 600 "$STATE"/*-password
  cd "$ROOT"; set -a; source .env; set +a
  export PQC_POSTGRES_ADMIN_TEST_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=$PQC_POSTGRES_ADMIN_USER password=$PQC_POSTGRES_ADMIN_PASSWORD sslmode=disable"
  export PQC_POSTGRES_APP_TEST_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=pqcscan_app password=$PQC_POSTGRES_APP_PASSWORD sslmode=disable"
  export PQC_RECOVERY_MANUAL_STATE="$STATE" PQC_RECOVERY_MANUAL_ORG="manual-recovery-$(date +%s)-$$"
  docker compose up -d postgres >/dev/null
  nohup env GOCACHE="$ROOT/.cache/go-build" go run ./scripts/helpers/recovery-manual-server </dev/null >"$LOG_FILE" 2>&1 & echo $! >"$PID_FILE"
  for _ in {1..200}; do [[ -f "$URL_FILE" ]] && break; running || { tail -20 "$LOG_FILE" >&2; exit 1; }; sleep .05; done
  [[ -f "$URL_FILE" ]] || { echo 'manual recovery server did not start' >&2; exit 1; }
  status
}
status(){ if running; then echo "running: $(<"$URL_FILE")"; echo 'Chrome will show a self-signed certificate warning in this evaluation harness.'; else echo 'stopped'; fi; }
copy_file(){ private_file "$1"; if command -v pbcopy >/dev/null; then pbcopy <"$1"; echo 'copied to clipboard'; else echo "protected file: $1"; fi; }
recovery(){ files=("$STATE"/handoff/recovery-*.cap); [[ -f "${files[0]}" ]] || { echo 'begin recovery in the browser first' >&2; exit 1; }; copy_file "${files[0]}"; }
command="${1:-start}"
case "$command" in start) start;; status) status;; credentials) copy_file "$STATE/actor-password";; recovery) recovery;; new-password) copy_file "$STATE/new-password";; stop) stop;; *) usage; exit 2;; esac
