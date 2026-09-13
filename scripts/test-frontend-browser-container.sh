#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_root=$(CDPATH= cd -- "$script_dir/.." && pwd)
image="mcr.microsoft.com/playwright@sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948"
node_modules_volume="pqcscan-playwright-node-modules-v160"
dashboard_node_modules_volume="pqcscan-playwright-dashboard-node-modules-v160"
api_client_node_modules_volume="pqcscan-playwright-api-client-node-modules-v160"
provider_admin_node_modules_volume="pqcscan-playwright-provider-admin-node-modules-v160"
npm_cache_volume="pqcscan-playwright-npm-cache-v160"

docker run --rm \
  --volume "$project_root:/workspace:ro" \
  --volume "$node_modules_volume:/workspace/web/node_modules" \
  --volume "$dashboard_node_modules_volume:/workspace/web/apps/dashboard/node_modules" \
  --volume "$api_client_node_modules_volume:/workspace/web/packages/api-client/node_modules" \
  --volume "$provider_admin_node_modules_volume:/workspace/web/apps/provider-admin/node_modules" \
  --volume "$npm_cache_volume:/npm-cache" \
  --workdir /workspace/web \
  --env npm_config_cache=/npm-cache \
  "$image" \
  npm ci --ignore-scripts

docker run --rm --init --ipc=host --network none \
  --volume "$project_root:/workspace:ro" \
  --volume "$node_modules_volume:/workspace/web/node_modules" \
  --volume "$dashboard_node_modules_volume:/workspace/web/apps/dashboard/node_modules" \
  --volume "$api_client_node_modules_volume:/workspace/web/packages/api-client/node_modules" \
  --volume "$provider_admin_node_modules_volume:/workspace/web/apps/provider-admin/node_modules" \
  --tmpfs /tmp/pqcscan-browser-results:rw,noexec,nosuid,nodev,size=256m \
  --workdir /workspace/web \
  --env PQC_PLAYWRIGHT_OUTPUT_DIR=/tmp/pqcscan-browser-results \
  "$image" \
  npm run test:browser

docker run --rm --init --ipc=host --network none \
  --volume "$project_root:/workspace:ro" \
  --volume "$node_modules_volume:/workspace/web/node_modules" \
  --volume "$dashboard_node_modules_volume:/workspace/web/apps/dashboard/node_modules" \
  --volume "$api_client_node_modules_volume:/workspace/web/packages/api-client/node_modules" \
  --volume "$provider_admin_node_modules_volume:/workspace/web/apps/provider-admin/node_modules" \
  --tmpfs /tmp/pqcscan-browser-results:rw,noexec,nosuid,nodev,size=256m \
  --workdir /workspace/web \
  --env PQC_PLAYWRIGHT_OUTPUT_DIR=/tmp/pqcscan-browser-results \
  "$image" \
  npm run test:admin:browser

docker run --rm --init --ipc=host --network none \
  --volume "$project_root:/workspace:ro" \
  --volume "$node_modules_volume:/workspace/web/node_modules" \
  --volume "$dashboard_node_modules_volume:/workspace/web/apps/dashboard/node_modules" \
  --volume "$api_client_node_modules_volume:/workspace/web/packages/api-client/node_modules" \
  --volume "$provider_admin_node_modules_volume:/workspace/web/apps/provider-admin/node_modules" \
  --tmpfs /tmp/pqcscan-browser-results:rw,noexec,nosuid,nodev,size=256m \
  --workdir /workspace/web \
  --env HOME=/root \
  --env PQC_PLAYWRIGHT_OUTPUT_DIR=/tmp/pqcscan-browser-results \
  "$image" \
  npm run test:admin:supported-browsers
