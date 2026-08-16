# ADR 0076: Broker image release and exact admission

- **Status:** Accepted as a cloud-free release/admission contract
- **Date:** 2026-08-16

## Context

ADR 0075 packages the collector broker as a third workload, but the tag-only discovery release and admission contracts covered only controller and collector images. A live broker identity drill must not bypass immutable image provenance. The repository name `pqcscan-collector-broker` also shares a prefix with `pqcscan-collector`, so an unbounded collector glob could accidentally match the broker.

## Decision

Extend the closed discovery release matrix with the fixed `collector-broker` role, `deploy/broker/Dockerfile`, and `ghcr.io/fkadusei/pqcscan-collector-broker`. Apply the existing tag, source-version, main-containment, multi-architecture, SBOM, maximum-provenance, GitHub OIDC, Cosign v3 bundle, signed role, and immediate-verification controls without adding a manual trigger or persistent signing secret.

Add a separate enforce-mode broker `ClusterImagePolicy`. Bind every discovery policy to its exact repository in digest form with `@sha256:**`; do not use a repository-prefix glob. Extend independent verification and the secret-safe live admission harness so controller, collector, and broker must be qualified together. Missing, substituted, mutable, unavailable, or unrelated images fail closed.

## Consequences

- The three discovery images have separate release roles, repositories, Dockerfiles, verification claims, and admission policies.
- `pqcscan-collector` admission cannot match `pqcscan-collector-broker` by prefix.
- The contract is built and cloud-free tested, but no broker image is published, independently verified, or locally admitted until an approved tag workflow and separate live evidence complete.
- Image admission grants no workload identity, tenant, run, provider, credential, network, policy, or posture authority.

## Rejected alternatives

- Admit the broker under the collector repository glob or role claim.
- Run the live identity drill with an unsigned local broker image.
- Add a manual release trigger, mutable tag, wildcard repository, static Cosign key, or verification bypass.
