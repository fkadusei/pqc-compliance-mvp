# ADR 0053: Sigstore Kubernetes signature admission

- Status: accepted
- Date: 2026-08-15

## Context

The worker release pipeline produces a keyless Cosign signature over one immutable multi-architecture GHCR digest and independently verifies an exact GitHub Actions workflow identity. Digest pinning in a Deployment prevents tag drift but does not prove that an approved release workflow produced the image. A custom admission webhook would duplicate difficult certificate, transparency-log, registry, Kubernetes availability, and policy work while creating another privileged component to secure.

The product must remain portable across managed, BYOC, on-premises, and air-gapped deployments. It must also fail closed when a controller, registry, trust root, or signature is unavailable, without granting the worker ambient registry or Kubernetes API authority.

## Decision

Use Sigstore policy-controller as an independently governed deployment dependency and keep its policy in a controller-specific overlay outside the portable scanner and worker core. Opt in only the worker namespace. Require `failurePolicy: Fail` and `no-match-policy: deny`.

The `ClusterImagePolicy` matches only `ghcr.io/fkadusei/pqcscan-worker`, uses public Fulcio and Rekor verification, pins the exact GitHub Actions OIDC issuer, and accepts only the exact release workflow in this repository at a strict semantic-version tag. It contains one authority, enforce mode, no wildcard subject, no issuer regular expression, no static pass, and no transparency-log bypass. The worker Deployment separately requires a lowercase SHA-256 digest and uses the same GHCR repository as the release workflow.

Private-registry credentials are operator-provided, read-only, and consumed as an image pull secret; they are not mounted into the worker. The live qualification script accepts an existing Docker configuration file rather than a token argument, creates the Secret only in a disposable namespace, and deletes the namespace on exit.

## Consequences

An admitted worker image must have a valid signature from the expected repository workflow/tag identity, and an unrelated image is denied in the opted-in namespace. The controller remains a privileged cluster dependency whose chart, images, RBAC, webhook availability, upgrades, and recovery require separate qualification. The currently reviewed upstream chart has a mutable deletion-hook image, so it is not production-approved without patching or an immutable replacement.

Public Sigstore and private GHCR availability are dependencies for this profile. Air-gapped deployments need a reviewed mirrored image/signature layout, private or serialized `TrustRoot`, transparency/inclusion verification, and rotation process. Disabling Rekor verification is not an acceptable air-gap design. The first local controller exercise proved policy readiness, fail-closed configuration, and unrelated-image denial; positive admission of the private `v0.25.0` digest remains gated on a short-lived package-read credential.
