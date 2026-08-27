#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
qualification_dir=$(mktemp -d "${TMPDIR:-/tmp}/pqcscan-real-dashboard.XXXXXX")
qualification_output="$qualification_dir/asset-detail.json"
cleanup() {
  rm -rf -- "$qualification_dir"
}
trap cleanup EXIT HUP INT TERM

: "${PQC_POSTGRES_ADMIN_TEST_DSN:?PQC_POSTGRES_ADMIN_TEST_DSN is required}"
: "${PQC_POSTGRES_APP_TEST_DSN:?PQC_POSTGRES_APP_TEST_DSN is required}"

cd "$project_root"
PQC_REAL_SCAN_DASHBOARD_OUTPUT="$qualification_output" \
  GOCACHE="$project_root/.cache/go-build" \
  go test -count=1 -tags=postgres_integration ./internal/webbff -run '^TestPostgresOIDCBFFLifecycle$' -v

cd "$project_root/web"
if [ -z "${PQC_REAL_SCAN_REPOSITORY:-}" ]; then
  PQC_REAL_SCAN_EXPECT_RSA=1
else
  PQC_REAL_SCAN_EXPECT_RSA=0
fi
PQC_REAL_SCAN_DASHBOARD_INPUT="$qualification_output" \
  PQC_REAL_SCAN_EXPECT_RSA="$PQC_REAL_SCAN_EXPECT_RSA" \
  PATH="/opt/homebrew/opt/node@24/bin:$PATH" \
  npm test -- --run apps/dashboard/src/RealScanQualification.test.tsx

echo "Real scanner -> hybrid acceptance -> PostgreSQL -> API -> BFF -> React qualification passed"
