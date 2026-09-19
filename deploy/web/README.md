# Matched PQCScan web image

This directory contains the D4D matched-image build contract. It builds the Go BFF and production React dashboard from the same source version, fails if their versions differ, and places both in one minimal non-root image.

The image is a packaging foundation, not a production-qualified service. It defaults to `pqcscan-web version`. The current `pqcscan-web run` configuration is evaluation-only and must not be relabeled as the D4C/D4D production runtime. A reviewed production configuration/source loader and exact deployment-provider qualification remain open.

Local validation:

```sh
docker build --platform=linux/arm64 -f deploy/web/Dockerfile -t pqcscan-web-d4d:local .
docker run --rm pqcscan-web-d4d:local version
docker run --rm --entrypoint /bin/sh pqcscan-web-d4d:local -c \
  'id && cat /opt/pqcscan/release/matched-web.json && test -f /opt/pqcscan/web/index.html'
```

Expected version is the current `internal/app.Version`. Local image tags are not release authority.

The protected tag workflow `.github/workflows/release-web-image.yml` builds Linux AMD64/ARM64, attaches SBOM/provenance, signs the immutable digest with GitHub OIDC/Cosign v3 and verifies exact source, revision, tag, role and matched-bundle claims. Independently verify an approved released digest with `deploy/release/verify-web-image.sh`; never deploy a mutable tag.

See [Authenticated gateway and matched web packaging](../../docs/AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md) and [ADR 0205](../../docs/adr/0205-authenticated-gateway-and-matched-web-packaging.md).
