#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
test -f .env || { printf '%s\n' 'missing protected .env' >&2; exit 1; }
set -a
. ./.env
set +a

state_root=$(mktemp -d "${TMPDIR:-/tmp}/pqcscan-recovery-outage.XXXXXX")
chmod 700 "$state_root"
state_root=$(CDPATH= cd -- "$state_root" && pwd -P)
status_file="$state_root/status.json"
handoff_root="$state_root/handoff"
log_file="$state_root/probe.log"
mkdir "$handoff_root"
chmod 700 "$handoff_root"
organization_id="recovery-outage-$(date +%s)-$$"
probe_pid=''

cleanup() {
  docker compose up -d postgres >/dev/null 2>&1 || true
  if test -n "$probe_pid"; then kill "$probe_pid" >/dev/null 2>&1 || true; wait "$probe_pid" >/dev/null 2>&1 || true; fi
  docker compose exec -T postgres psql --set=ON_ERROR_STOP=1 --username "$PQC_POSTGRES_ADMIN_USER" --dbname "$PQC_POSTGRES_DB" \
    --command "DELETE FROM audit_events WHERE organization_id='$organization_id'; DELETE FROM organizations WHERE id='$organization_id';" >/dev/null 2>&1 || true
  rm -rf "$state_root"
}
trap cleanup EXIT INT TERM

export PQC_RECOVERY_APP_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=pqcscan_app password=$PQC_POSTGRES_APP_PASSWORD sslmode=disable"
env GOCACHE="$root/.cache/go-build" go run ./scripts/helpers/recovery-supervisor-probe \
  --status "$status_file" --handoff "$handoff_root" --organization "$organization_id" >"$log_file" 2>&1 &
probe_pid=$!

wait_status() {
  expected=$1
  count=0
  while test "$count" -lt 200; do
    if test -f "$status_file" && grep -q "\"running\":true" "$status_file" && grep -q "\"ready\":$expected" "$status_file"; then return 0; fi
    kill -0 "$probe_pid" 2>/dev/null || { printf '%s\n' 'recovery supervisor probe exited' >&2; tail -n 10 "$log_file" >&2 || true; return 1; }
    sleep 0.05
    count=$((count + 1))
  done
  printf '%s\n' "timed out waiting for readiness=$expected" >&2
  return 1
}

wait_status true
docker compose stop postgres >/dev/null
wait_status false
kill -0 "$probe_pid"
docker compose up -d postgres >/dev/null
count=0
until docker compose exec -T postgres pg_isready --username "$PQC_POSTGRES_ADMIN_USER" --dbname "$PQC_POSTGRES_DB" >/dev/null 2>&1; do
  count=$((count + 1)); test "$count" -lt 100 || exit 1; sleep 0.1
done
wait_status true
if grep -Eqi 'password|private key|recovery token|postgresql://|host=.*password=' "$log_file"; then
  printf '%s\n' 'secret canary appeared in outage output' >&2
  exit 1
fi
printf '%s\n' 'production recovery supervisor PostgreSQL outage/recovery passed'
