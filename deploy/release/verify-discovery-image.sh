#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE_REF:?set IMAGE_REF to an immutable controller, collector, or collector-broker image digest}"
: "${RELEASE_TAG:?set RELEASE_TAG to the exact semantic version tag}"
: "${RELEASE_COMMIT:?set RELEASE_COMMIT to the exact 40-character source commit}"

if [[ ! "${IMAGE_REF}" =~ ^ghcr\.io/fkadusei/pqcscan-(controller|collector|collector-broker)@sha256:[0-9a-f]{64}$ ]]; then
  echo "IMAGE_REF must use an approved discovery repository and lowercase SHA-256 digest" >&2
  exit 1
fi
if [[ ! "${RELEASE_TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "RELEASE_TAG must be an exact semantic version tag" >&2
  exit 1
fi
if [[ ! "${RELEASE_COMMIT}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "RELEASE_COMMIT must be an exact lowercase 40-character commit" >&2
  exit 1
fi
if [[ "${IMAGE_REF}" == ghcr.io/fkadusei/pqcscan-controller@* ]]; then
  role="controller"
elif [[ "${IMAGE_REF}" == ghcr.io/fkadusei/pqcscan-collector-broker@* ]]; then
  role="collector-broker"
else
  role="collector"
fi

cosign verify \
  --certificate-identity "https://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/release-discovery-images.yml@refs/tags/${RELEASE_TAG}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  -a "org.opencontainers.image.source=https://github.com/fkadusei/pqc-compliance-mvp" \
  -a "org.opencontainers.image.revision=${RELEASE_COMMIT}" \
  -a "pqcscan.release.ref=refs/tags/${RELEASE_TAG}" \
  -a "pqcscan.workload.role=${role}" \
  "${IMAGE_REF}"
