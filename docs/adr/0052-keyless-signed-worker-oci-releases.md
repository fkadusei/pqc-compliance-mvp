# ADR 0052: Keyless signed worker OCI releases

- Status: accepted
- Date: 2026-08-15

## Context

The Kubernetes worker baseline rejects mutable tags but has no artifact to substitute for its placeholder digest. A registry digest proves immutability, not who built the image or from which source. A long-lived CI signing key would add a high-value secret, rotation and recovery obligations, and an export path contrary to the project's custody principles. GitHub's artifact-attestation service is not portable and private-repository availability depends on the account plan.

## Decision

Publish only from reviewed version-tag pushes whose commit is already contained in `main`. Build one Linux AMD64/ARM64 OCI manifest list with a narrowed Docker context, pinned base-image digests, a static CGO-disabled worker binary, SPDX SBOM, and maximum BuildKit provenance. Do not publish `latest`; deployment consumes only the manifest-list digest.

Use a GitHub environment for external approval and GitHub Actions OIDC for keyless Cosign signing. The release job receives only contents read, package write, and identity-token write permissions. Every third-party action is pinned to an exact commit. Sign the image digest with repository-source, source-commit, and release-ref annotations, then verify it in the same job against the exact workflow-at-tag certificate identity and `https://token.actions.githubusercontent.com` issuer. Local verification applies the same closed identity, digest, and annotation checks and exposes no insecure bypass.

The release workflow has no pull-request or manual trigger, does not retain checkout credentials, uses only the ephemeral GitHub token for GHCR, and rejects a tag whose commit is not an ancestor of `main`. Repository rules must separately protect the environment, workflow, and version tags.

## Consequences

No persistent signing private key exists, and the signed digest transitively protects the manifest descriptors selecting both platform images and attached OCI attestations. Release consumers can verify origin independently of the control plane. Sigstore's public service remains an online availability and trust dependency for this profile. The first authorized development release, `v0.25.0`, completed this path and was independently verified. Local Kubernetes admission of its Cosign v3 bundle is qualified; production controller packaging/availability, offline trust/mirroring, release retention, Helm/OpenShift packaging, runtime qualification, and independent production release approval remain later gates.
