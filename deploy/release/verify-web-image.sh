#!/bin/sh
set -eu

: "${IMAGE_REF:?IMAGE_REF is required}"
: "${RELEASE_TAG:?RELEASE_TAG is required}"
: "${RELEASE_COMMIT:?RELEASE_COMMIT is required}"

case "$IMAGE_REF" in
  ghcr.io/fkadusei/pqcscan-web@sha256:????????????????????????????????????????????????????????????????) ;;
  *) echo "web image must use the approved repository and immutable sha256 digest" >&2; exit 1 ;;
esac
image_digest=${IMAGE_REF##*@sha256:}
case "$image_digest" in
  *[!0-9a-f]*|'') echo "web image digest must be lowercase hexadecimal" >&2; exit 1 ;;
esac
tag_version=${RELEASE_TAG#v}
old_ifs=$IFS
IFS=.
set -- $tag_version
IFS=$old_ifs
if [ "$RELEASE_TAG" = "$tag_version" ] || [ "$#" -ne 3 ]; then
  echo "release tag is invalid" >&2
  exit 1
fi
case "$1$2$3" in
  *[!0-9]*|'') echo "release tag is invalid" >&2; exit 1 ;;
esac
case "$RELEASE_COMMIT" in
  ????????????????????????????????????????) ;;
  *) echo "release commit is invalid" >&2; exit 1 ;;
esac
case "$RELEASE_COMMIT" in
  *[!0-9a-f]*) echo "release commit must be lowercase hexadecimal" >&2; exit 1 ;;
esac

exec cosign verify \
  --certificate-identity "https://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/release-web-image.yml@refs/tags/${RELEASE_TAG}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  -a "org.opencontainers.image.source=https://github.com/fkadusei/pqc-compliance-mvp" \
  -a "org.opencontainers.image.revision=${RELEASE_COMMIT}" \
  -a "pqcscan.release.ref=refs/tags/${RELEASE_TAG}" \
  -a "pqcscan.workload.role=web" \
  -a "pqcscan.web.bundle=matched-v1" \
  "$IMAGE_REF"
