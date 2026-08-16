# ADR 0068: Keyless discovery image release and admission

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

ADR 0067 introduced separate controller and collector images and a Helm package that requires immutable digests, but a digest alone does not prove which reviewed workflow built either role. The existing worker release and admission authority is intentionally limited to `pqcscan-worker` and must not be reused implicitly for discovery workloads. Controller and collector images also must not be interchangeable because they have different identities, network authority, and control-plane operations.

## Decision

Add one tag-only GitHub Actions release workflow with a closed two-entry matrix for `pqcscan-controller` and `pqcscan-collector`. A release is accepted only from an exact semantic-version tag whose source version matches and whose commit is already contained in `main`. Each role uses its own Dockerfile and fixed GHCR repository, builds Linux AMD64/ARM64 images, publishes no `latest` tag, attaches SPDX SBOM and maximum BuildKit provenance, and signs the exact manifest-list digest with short-lived GitHub Actions OIDC authority. Signed annotations bind repository source, source commit, release ref, and exact workload role. The workflow immediately verifies all claims against its workflow-at-tag certificate identity and public Fulcio/Rekor path.

Extend the independent cluster-scoped admission chart with one enforce-mode `ClusterImagePolicy` per discovery repository. Each policy fixes the repository, GitHub OIDC issuer, exact discovery release workflow at a semantic-version tag, Cosign v3 bundle format, signing predicate, Fulcio, and Rekor. Private bundle discovery uses an explicit same-repository source and the fixed namespaced `pqcscan-discovery-registry` Docker-config Secret already required by the workload chart; the secret remains operator-provided, read-only, and is never mounted into a workload. Values cannot alter release authority. Workload manifests continue to pin independently verified digests; admission adds provenance authentication rather than replacing digest pinning.

Provide an independent local verifier that accepts only one approved discovery repository at a lowercase SHA-256 digest, derives the role from that repository, and verifies the same workflow, issuer, commit, release-ref, source, and role claims. No persistent signing key, private-key body, deploy token, mutable tag, alternate repository, manual workflow trigger, or insecure verification bypass is introduced.

## Consequences

- Release and admission contracts for both discovery roles are built and cloud-free testable.
- The two images cannot be swapped without failing repository, role annotation, workload schema, or admission checks.
- Publishing requires a reviewed `discovery-image-release` GitHub environment and an authorized version tag; repository files alone cannot qualify those external controls.
- A tag must publish both images and their exact digests must pass independent verification plus live positive and negative admission before the images are locally admission-qualified. Release `v0.31.0` satisfied this local gate on 2026-08-16; production platform qualification remains separate.
- Approved workload issuance/CSI integration, broker peer identity, policy-controller distribution, live rollout/failure/recovery, exact CNI/provider egress, OpenShift, and air-gap trust remain separate qualification work.

## Rejected alternatives

- Reuse the worker workflow identity or repository wildcard for all workload images.
- Use one multi-role image or allow controller and collector repositories through configurable values.
- Store a long-lived Cosign private key in GitHub or Kubernetes.
- Treat provenance/SBOM generation, Helm rendering, or policy rendering as live signature admission or HA evidence.
