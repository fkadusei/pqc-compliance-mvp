# ADR 0096: Worker credential-broker OCI release and exact admission

## Status

Accepted as built, published, locally provenance-admitted and locally executed under ADR 0100 evaluation controls. Historical v0.39.0 established the broker artifact but predates executable remote mTLS. Protected v0.40.0 at commit `111210b3a8cebe138e3be428abb6f5626557232c` published command-capable broker digest `sha256:3d2461f620d9f5cbd47877970eda640cc6864fc07747df5d02a1c35eac37afa2`; workflow and independent Cosign verification passed, and Docker Desktop admitted it only with worker digest `sha256:8eb06113d45159034d290f4dcbd4e4c99f8a133d58b6435fd2fdb21eed96147b` while denying unavailable substitutions and an unrelated repository. Current chart 0.4.1 pins and locally executes that pair. External identity/IAM, managed custody, provider/KMS egress and production qualification remain open.

## Context

The scan worker cannot acquire a governed private GitHub repository by itself. It uses a separate `pqcscan-credential-broker` process over a mutually authenticated private Unix socket. The broker independently redeems exact lease authority, uses the approved GitHub App signer, issues one repository/contents-read token, owns provider cleanup and confirms the secret-free migration-024 lifecycle.

The worker already has a signed OCI release contract. The discovery release matrix separately covers controller, collector and `pqcscan-collector-broker`. The worker-side `pqcscan-credential-broker` had only a local executable and no role-specific image, tag workflow, signed identity, independent verifier or admission policy. Running a released worker beside a locally built or unsigned broker would leave the component with provider-token and App-signing authority outside the release boundary.

## Decision

Add a fourth, distinct workload artifact for the worker credential broker:

- fixed repository `ghcr.io/fkadusei/pqcscan-credential-broker`;
- minimal `deploy/worker-broker/Dockerfile` that copies only the broker command plus internal packages, cross-builds with CGO disabled and runs as non-root;
- tag-only `release-worker-broker-image.yml` using the existing protected `worker-image-release` environment;
- Linux AMD64/ARM64 manifest, SPDX SBOM, maximum BuildKit provenance and no `latest` tag;
- keyless Cosign v3 bundle signing through the exact GitHub Actions OIDC workflow/tag identity;
- signed source, commit, release-ref and `pqcscan.workload.role=credential-broker` claims;
- independent `verify-worker-broker-image.sh` accepting only the exact repository/digest, workflow, issuer, commit, ref and role; and
- separate enforce-mode worker credential-broker `ClusterImagePolicy` in the standalone and Helm admission packages.

The broker policy uses exact `ghcr.io/fkadusei/pqcscan-credential-broker@sha256:**` matching and the worker registry pull secret. It cannot admit `pqcscan-worker`, `pqcscan-collector-broker`, a repository prefix, a tag, an unavailable digest, an unrelated workflow or an unrelated repository. The existing worker and three discovery authorities remain separate.

The live admission harness accepts an optional worker credential-broker digest only when an exact worker digest is also supplied. This prevents broker-only evidence from being represented as a released worker pair. Existing worker-only qualification remains available for its historical release evidence; the new pair is not qualified until both signed digests pass together.

## Trust and failure boundaries

Image admission proves only release provenance for one immutable executable. It grants no tenant, lease, credential, App signer, KMS, provider, network, socket, policy, scan, result or posture authority. The image contains no configuration, token, App private key, AWS credential, certificate, repository content or runtime socket directory.

Missing tag protection, mismatched source version, commit outside `main`, mutable reference, wrong repository/workflow/role, unpinned action, invalid signature, unavailable bundle or policy-controller failure closes release or admission. There is no static signing-key fallback, manual release trigger, `latest` publication, audit-only admission or repository-prefix authority.

## Runtime packaging progression

This ADR deliberately does not place the broker beside the worker. ADR 0098 defines separate Kubernetes Deployments, ServiceAccounts, CSI handoffs, internal Service and default-deny policies and now pins the verified v0.40.0 pair. The following execution and non-Kubernetes qualifications remain:

- separate worker and broker UIDs with one dedicated socket-access primary group on platforms that support the Unix peer contract;
- secure creation and ownership of the private socket directory without a privileged application container;
- separate configuration and mTLS client identity for broker-to-control-plane access;
- exact AWS KMS/GitHub/DNS egress for the broker and control-plane/KMS/provider egress required by the worker;
- managed result-signing custody, encrypted durable outbox and secret-free lifecycle correlation;
- OpenShift behavior where platform-assigned IDs cannot silently weaken peer authentication; and
- restart, termination, node-loss, cleanup uncertainty and recovery behavior using the released digests.

The v0.40.0 image is verified/admitted and selected by the command-capable pair chart; until live execution evidence exists it is not released worker execution or production qualification.

## Consequences

- Every token-bearing executable now has a defined role-specific supply-chain path.
- Worker chart 0.3.1 pins both independently verified worker and credential-broker digests without inventing release authority.
- A new protected workflow identity and GHCR package must be governed and qualified at the next approved version tag.
- The artifact increases the release/admission matrix but does not broaden runtime authority.
- OpenShift and Windows packaging remain explicitly unresolved rather than falling back to weaker local-peer identity.

## Rejected alternatives

- Run the worker credential broker from the worker image or collector-broker image.
- Admit it under the worker or collector-broker repository glob or workflow identity.
- Publish from a branch, manual workflow, mutable tag or commit not contained in `main`.
- Reuse a static Cosign key, skip transparency verification or accept legacy signature discovery.
- Package the sidecar before UID/GID, socket, identity and egress behavior are defined and tested.
