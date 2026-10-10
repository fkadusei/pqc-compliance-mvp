#!/usr/bin/env bash
set -euo pipefail
umask 077
restic_repo_root="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$restic_repo_root"
mkdir -p pqcscan-output
restic_output="$(mktemp -d "$restic_repo_root/pqcscan-output/restic-scanner-1-acceptance.XXXXXX")"
for restic_mode in native non-cgo; do
  restic_cgo=1
  if [ "$restic_mode" = non-cgo ]; then restic_cgo=0; fi
  env GOCACHE="$restic_repo_root/.cache/go-build" CGO_ENABLED="$restic_cgo" go build -o "$restic_output/pqcscan-$restic_mode" ./cmd/pqcscan
  for restic_pass in 1 2; do
    "$restic_output/pqcscan-$restic_mode" scan --source-roles --coverage-paths --output "$restic_output/$restic_mode-$restic_pass" testdata/public_repositories/restic-v0.19.0-source/repo
  done
done
node scripts/verify-restic-scanner-1.cjs "$restic_output"
printf 'Private acceptance artifacts: %s\n' "$restic_output"
