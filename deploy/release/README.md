# Signed worker image releases

PQCScan publishes the worker as a multi-architecture OCI image only from version tags already contained in `main`. The release workflow builds Linux AMD64 and ARM64 images, attaches an SPDX SBOM and maximum BuildKit provenance, pushes the manifest list to GHCR, signs its exact digest with short-lived GitHub Actions OIDC authority, and immediately verifies the digest, workflow identity, tag ref, repository, and source commit.

No persistent Cosign private key or password exists. Every third-party action is pinned to a full commit. The workflow has no pull-request or manual trigger, cannot publish `latest`, and receives only `contents:read`, `packages:write`, and `id-token:write` inside the release job. The checkout does not retain credentials. A release tag from a commit outside `main` fails before checkout or registry authentication.

## One-time repository governance

Create a GitHub environment named `worker-image-release`. Require an authorized reviewer and restrict deployment to protected version tags. Protect `v*` tags against deletion or movement, restrict tag creation to release maintainers, and keep workflow-file changes under required review. Configure the GHCR package so intended production environments can read it; a private package requires registry authentication.

These repository settings are authoritative external controls and cannot be proven by files in this repository. Review them during release qualification.

## Publishing

After the release commit is merged and the complete release gates pass, create and push an exact version tag:

```bash
git switch main
git pull --ff-only
git tag -a v0.25.0 -m "PQCScan v0.25.0"
git push origin v0.25.0
```

Do not create the first release tag until the `worker-image-release` environment and tag protection rules have been reviewed. The workflow summary prints the only deployment form accepted by the Kubernetes baseline:

```text
ghcr.io/fkadusei/pqcscan-worker@sha256:<manifest-list-digest>
```

Version and commit tags are discovery pointers, not deployment authority. Production manifests pin the digest.

## Independent verification

Install a verified Cosign release, authenticate to GHCR when the package is private, and provide the exact values shown by the release run:

```bash
export IMAGE_REF="ghcr.io/fkadusei/pqcscan-worker@sha256:<64-hex-digest>"
export RELEASE_TAG="v0.25.0"
export RELEASE_COMMIT="<40-hex-commit>"
make verify-worker-image
```

The verifier requires the Sigstore certificate identity:

```text
https://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/release-worker-image.yml@refs/tags/<release-tag>
```

and issuer `https://token.actions.githubusercontent.com`. It also verifies signed source, commit, and release-ref annotations. Cosign validates that the signature payload contains the requested image digest and checks transparency-log material; the script does not expose insecure bypass flags.

BuildKit stores the SBOM and provenance as OCI attestations referenced by the signed manifest list. Signing the manifest-list digest therefore protects the descriptors that select those attestations. Review the attached SBOM, materials, platforms, and builder information before promotion.

## Current boundary

This slice supplies the fail-closed GHCR build/sign/verify pipeline and a human/CI verification command; it does not claim that an authorized signed image has already been published. It does not yet enforce the signature inside Kubernetes, package a Helm/OpenShift release, mirror artifacts for an air gap, retain an offline Sigstore trust root, or qualify a production release. GitHub artifact attestations are not a required control because GitHub documents private-repository support as an Enterprise Cloud feature; the OCI-native BuildKit and Cosign path remains portable.
