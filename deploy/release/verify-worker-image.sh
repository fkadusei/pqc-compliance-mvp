#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE_REF:?set IMAGE_REF to ghcr.io/fkadusei/pqcscan-worker@sha256:<64-hex-digest>}"
: "${RELEASE_TAG:?set RELEASE_TAG to the exact release tag, for example v1.0.0}"
: "${RELEASE_COMMIT:?set RELEASE_COMMIT to the exact 40-hex source commit}"

if [[ ! "${IMAGE_REF}" =~ ^ghcr\.io/fkadusei/pqcscan-worker@sha256:[0-9a-f]{64}$ ]]; then
  echo "IMAGE_REF must be the approved GHCR repository plus an exact sha256 digest" >&2
  exit 2
fi
if [[ ! "${RELEASE_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
  echo "RELEASE_TAG must be an approved version tag" >&2
  exit 2
fi
if [[ ! "${RELEASE_COMMIT}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "RELEASE_COMMIT must be an exact lowercase 40-hex commit" >&2
  exit 2
fi
if ! command -v cosign >/dev/null 2>&1; then
  echo "cosign is required; install a verified release before continuing" >&2
  exit 2
fi

identity="https://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/release-worker-image.yml@refs/tags/${RELEASE_TAG}"

cosign verify \
  --certificate-identity "${identity}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  -a "org.opencontainers.image.source=https://github.com/fkadusei/pqc-compliance-mvp" \
  -a "org.opencontainers.image.revision=${RELEASE_COMMIT}" \
  -a "pqcscan.release.ref=refs/tags/${RELEASE_TAG}" \
  "${IMAGE_REF}"
