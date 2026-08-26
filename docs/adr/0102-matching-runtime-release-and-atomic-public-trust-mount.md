# ADR 0102: Matching runtime release and atomic public-trust mount

## Status

Accepted as built and locally qualified under the disposable Docker Desktop evaluation profile. Protected `v0.41.0` publishes independently verified worker and broker digests, chart 0.5.1 pins them, and the no-remount local gate passes. This is not production qualification.

## Context

ADR 0101 built two provider-neutral commands after the exact `v0.40.0` worker pair had required evaluation overlays. The shortest safe closure needs the worker image to initialize its own private runtime leaves and needs the broker to observe Kubernetes public ConfigMap rotation without a process remount. Adding a third always-running projector workload to the first matching chart would add image, identity, storage, availability and operational boundaries before authenticated bundle administration exists.

Kubernetes projects ConfigMap keys as exact `<mount>/key -> ..data/key` links and atomically replaces the intermediate `..data` link. The existing TLS public-PEM loader already permits only this contained shape and performs stable before/after checks. The enrollment loader previously accepted regular files only.

## Decision

Prepare source `0.41.0` and worker chart `0.5.0` as one fail-closed candidate:

- the worker Deployment uses the exact worker image and the same non-root identity for an `init-runtime` init container;
- the init container mounts only the workspace and outbox parent volumes, and the command creates or validates only the fixed private `0700` leaves;
- worker and broker image repositories remain role-fixed and their digest defaults are empty;
- template `required` checks refuse rendering until both independently verified release digests are supplied;
- the broker mounts the public trust ConfigMap as one read-only directory rather than stable `subPath` files;
- the enrollment loader accepts either a non-writable regular file or the exact relative `..data/<same filename>` Kubernetes link;
- the resolved target must remain a bounded regular file beneath the mount and must be the same file before and after reading; arbitrary, renamed, absolute and escaping links fail with a closed error; and
- the optional public CRL continues through the existing stable-PEM loader and revocation manager, which apply the same exact atomic-link boundary plus validity, issuer, CRL-number and same-number-content rollback checks.

The `project-broker-trust` command remains the stronger provider-neutral seam for generation/freshness-bound governed bundles and durable rollback state. It is not silently replaced by raw ConfigMap semantics and is not added as a third chart workload in this slice. A site may later integrate it behind authenticated bundle administration through a separate reviewed deployment change.

## Authority and data boundaries

The ConfigMap contains public enrollment fingerprints and an optional public CRL only. It contains no private key, provider credential, tenant selector, policy, scan target or posture authority. Tenant and runner authority still come from the broker's reviewed configuration plus certificate-derived identity and control-plane lease state. The init container receives no network authority, service-account token, configuration content, workload certificate or provider credential.

## Failure and compatibility behavior

- Empty or substituted image digests stop rendering.
- Unsafe runtime parents/leaves stop Pod initialization; the command never repairs an unsafe path.
- Missing, malformed, writable, unstable or substituted enrollment/CRL input retains only the already bounded application lifecycle behavior and cannot create new authorization.
- CRL rollback remains closed by the revocation lifecycle. Raw ConfigMap enrollment does not provide a monotonic bundle-generation floor; documentation and validation must not claim otherwise.
- Chart `0.4.1` and the published `v0.40.0` pair remain historical and unchanged. There is no compatibility fallback to the evaluation initializer or a mutable tag.

## Cryptographic agility

No new product cryptographic algorithm or profile is introduced. Enrollment fingerprints remain the registered SHA-384 workload profile; CRL verification remains inside the registered X.509/TLS workload profile. The change is filesystem/deployment plumbing and cannot select an algorithm from tenant, certificate or ConfigMap input.

## Consequences and remaining qualification

The release stays at two role-separated images and removes the remount dependency for Kubernetes public-trust updates. Full cloud-free gates, protected tag publication, independent Cosign/platform/SPDX/SLSA verification, digest pinning and the disposable live test covering same-image initialization, public enrollment rotation/removal, CRL update/rollback denial, broker/worker restart, outage behavior and cleanup passed. These remain local/evaluation results until the exact profile is exercised in an approved production-representative environment with retained independent approval.
