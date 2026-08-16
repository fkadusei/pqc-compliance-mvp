# ADR 0078: CSI atomic-mount consumption and real-binary preflight

## Status

Accepted and locally qualified for the Docker Desktop profile. Full service execution and production qualification remain open.

## Context

The cert-manager CSI driver presents rotating files through Kubernetes' atomic projected-volume layout. Each requested filename is a symbolic link to `..data/<same filename>`, and the resolved file is root-owned with the workload `fsGroup` and read-only mode `0440`. PQCScan previously rejected every symbolic link and accepted only mode `0600`, making the approved CSI handoff impossible to consume. Rendering and public-certificate issuance tests could not expose this application boundary.

The controller, collector, and collector-broker also needed a way to prove that their real binaries can consume mounted identity before introducing GitHub App custody, provider egress, PostgreSQL, or a complete control plane into the same drill.

## Decision

TLS material loading permits only two path forms:

- a bounded regular file; or
- the exact relative link `..data/<same filename>` whose fully resolved target remains beneath the mounted directory.

The loader resolves and checks the mount root, link text, contained regular target, size and permissions before opening. It re-resolves the link and compares file identity after reading. Atomic rotation during a read therefore fails closed and is retried by the existing lifecycle rather than combining generations. Arbitrary, absolute, renamed, traversing, outside-root, non-regular, oversized, or changed links remain rejected.

Private-key targets must be owner-readable and may have only owner write plus group read: `0400`, `0440`, `0600`, or `0640`. Owner execute, group write/execute, and all world permissions are forbidden. Group-read is the dedicated Pod `fsGroup` handoff; no Kubernetes Secret is created.

The three real discovery binaries expose a read-only `identity-check` command. Controller and collector validate one exact client-only SPIFFE identity. The broker validates independent client-only and server-only identities, including the exact internal broker Service DNS SAN. Output is fixed and contains no path, certificate, fingerprint, key, provider, or tenant detail. The command grants no tenant, run, credential, network, policy, or posture authority.

## Consequences

The Docker Desktop drill cross-builds the real Linux binaries, copies them into memory-backed volumes of pinned non-root holder Pods, and executes the checks against live CSI mounts. This avoids publishing unreviewed images and avoids introducing an exportable GitHub App key into the production chart. A wrong controller role fails closed.

This qualifies real-binary identity consumption only. Normal long-running service execution, authenticated enrollment synchronization, automatic renewal observed by the applications, revocation consumption, signer recovery, multi-replica rollout, released-image execution, non-exportable App custody, and production platforms remain separate work.
