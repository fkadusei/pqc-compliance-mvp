# ADR 0079: Governed workload enrollment projection

## Status

Accepted for the current development slice.

## Context

The control plane already hot-reloads an exact SPIFFE ID and SHA-384 public-certificate fingerprint registry. Cert-manager CSI now issues and mounts node-generated short-lived identities into the real discovery binaries, but renewal produces a new public certificate and therefore a new fingerprint. Manually editing the registry cannot support a long-running fleet. Accepting any certificate signed by the issuer, or deriving tenant and role authority from a mounted certificate, would erase the explicit enrollment boundary established by ADRs 0045 and 0046.

## Decision

Add a separate `pqcscan-enrollment-projector` executable. Its strict versioned plan is operator-governed authority: it names one trust domain, each exact canonical SPIFFE identity, and one or two public-certificate paths for controlled rotation overlap. Certificate content can confirm that exact approved identity but cannot add or change organization, workload type, subject, trust domain, or role.

The projector reads only bounded stable public PEM certificate chains. It never accepts a private-key path, decodes a private key, or emits certificate bodies or local paths. A leaf must be current, client-auth-only, contain exactly the governed SPIFFE URI, and contain no DNS, IP, or email SAN. Regular files and only the contained Kubernetes CSI `..data/<same filename>` link are accepted. Duplicate paths, fingerprints, unknown fields, mutable plan permissions, malformed chains, excessive overlap, and role substitution fail closed with fixed errors.

After complete validation, the projector sorts entries deterministically and atomically publishes schema `1.0.0` using mode `0640`, file sync, rename, and directory sync. The output is consumed unchanged by the existing `FileWorkloadIdentitySource`; the API continues to validate issuer trust and the exact fingerprint on every workload request. The command is cancellable and repeatedly reconciles at a bounded interval.

The included file-plan adapter is evaluation only. Production governance must deliver the same plan through authenticated administration with immutable audit, authorization, revocation telemetry, and fleet rollout evidence. A failed or stale production source must fail closed within an approved bound; this slice does not claim that production adapter.

## Consequences

- CSI renewal can be projected into the existing exact-fingerprint registry without moving private keys.
- Two public certificates may overlap for one governed SPIFFE identity; broader or unlimited overlap is rejected.
- Certificate-controlled role or tenant escalation remains impossible at this boundary.
- The control plane registry schema and authenticator do not change.
- Long-running controller, collector, broker, and API execution with renewal and revocation consumption remains the next qualification slice.

## Rejected alternatives

- **Trust every certificate from the CA:** makes issuance equivalent to application authorization.
- **Derive identity authority from the certificate alone:** lets certificate content select tenant and role.
- **Send private keys to the enrollment service:** violates the project charter and is unnecessary for public fingerprint enrollment.
- **Write the registry in place:** permits partial authority snapshots.
- **Allow an unbounded certificate history:** silently preserves revoked or abandoned authority.
