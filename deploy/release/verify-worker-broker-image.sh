#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE_REF:?set IMAGE_REF to the immutable worker credential-broker image digest}"
: "${RELEASE_TAG:?set RELEASE_TAG to the immutable release tag}"
: "${RELEASE_COMMIT:?set RELEASE_COMMIT to the 40-character source commit}"

if [[ ! "$IMAGE_REF" =~ ^ghcr\.io/fkadusei/pqcscan-credential-broker@sha256:[0-9a-f]{64}$ ]]; then
  echo "IMAGE_REF must use the exact worker credential-broker repository and a lowercase SHA-256 digest" >&2
  exit 1
fi
if [[ ! "$RELEASE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "RELEASE_TAG must be an exact semantic version tag" >&2
  exit 1
fi
if [[ ! "$RELEASE_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
  echo "RELEASE_COMMIT must be a lowercase 40-character commit" >&2
  exit 1
fi
if ! command -v cosign >/dev/null 2>&1; then
  echo "cosign is required" >&2
  exit 1
fi

cosign verify \
  --certificate-identity "https://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/release-worker-broker-image.yml@refs/tags/${RELEASE_TAG}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  -a "org.opencontainers.image.source=https://github.com/fkadusei/pqc-compliance-mvp" \
  -a "org.opencontainers.image.revision=${RELEASE_COMMIT}" \
  -a "pqcscan.release.ref=refs/tags/${RELEASE_TAG}" \
  -a "pqcscan.workload.role=credential-broker" \
  "$IMAGE_REF"
