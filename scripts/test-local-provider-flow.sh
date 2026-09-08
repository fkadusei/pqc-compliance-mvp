#!/usr/bin/env bash
set -euo pipefail

# Disposable qualification only. Never source a real environment/credential file.
repo_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"
manual_hold=0
case "${1:-}" in
  "") ;;
  --manual) manual_hold=900 ;;
  *) echo 'Usage: scripts/test-local-provider-flow.sh [--manual]' >&2; exit 2 ;;
esac
if [[ -d /opt/homebrew/opt/node@24/bin ]]; then export PATH="/opt/homebrew/opt/node@24/bin:$PATH"; fi
browser_binary="${PQC_BROWSER_EXECUTABLE:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
if [[ ! -x "$browser_binary" ]]; then echo 'Set PQC_BROWSER_EXECUTABLE to an installed Chrome/Chromium executable.' >&2; exit 1; fi
if [[ "${DOCKER_HOST:-unix://local}" != unix://* ]]; then echo 'This lab requires a local Docker Unix socket.' >&2; exit 1; fi
docker_endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
if [[ "$docker_endpoint" != unix://* ]]; then echo 'This lab refuses a remote Docker context.' >&2; exit 1; fi
npm --prefix web run build:admin

lab_container="pqcscan-provider-lab-$$"
docker run --rm -d --name "$lab_container" -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1::5432 postgres:17-bookworm >/dev/null
cleanup() { docker stop "$lab_container" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for attempt in {1..60}; do
  if docker exec "$lab_container" pg_isready -U postgres >/dev/null 2>&1; then break; fi
  if [[ "$attempt" == 60 ]]; then echo 'Disposable database did not become ready.' >&2; exit 1; fi
  sleep 1
done
docker exec "$lab_container" psql -U postgres -v ON_ERROR_STOP=1 -c 'CREATE ROLE pqcscan_app LOGIN' >/dev/null
docker exec "$lab_container" psql -U postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE pqcscan' >/dev/null
lab_port="$(docker port "$lab_container" 5432/tcp | sed -E 's/.*:([0-9]+)$/\1/')"
export PQC_POSTGRES_ADMIN_TEST_DSN="host=127.0.0.1 port=$lab_port dbname=pqcscan user=postgres sslmode=disable"
export PQC_POSTGRES_APP_TEST_DSN="host=127.0.0.1 port=$lab_port dbname=pqcscan user=pqcscan_app sslmode=disable"
export PQC_PROVIDER_FULL_BROWSER=1 PQC_PROVIDER_FLOW_HOLD_SECONDS="$manual_hold" PQC_BROWSER_EXECUTABLE="$browser_binary"
if [[ "$manual_hold" != 0 ]]; then echo 'The verified disposable UI stays available for 15 minutes. Ctrl-C stops the lab and removes its database.'; fi
env GOCACHE="$repo_dir/.cache/go-build" go test -count=1 -timeout=20m -tags=postgres_integration ./internal/storage/postgres -run '^TestPostgresProviderFullBrowserFlow$' -v
