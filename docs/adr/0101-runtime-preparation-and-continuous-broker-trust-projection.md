# ADR 0101: Runtime preparation and continuous broker trust projection

## Status

Accepted as built and cloud-free tested in source. The commands are not present in the published v0.40.0 images. ADR 0102 integrates `init-runtime` into the digest-empty source-0.41.0/chart-0.5.0 candidate but deliberately keeps `project-broker-trust` outside the initial two-image chart. No v0.41.0 release or live-platform qualification is claimed yet.

## Context

ADR 0100 locally executed the exact v0.40.0 worker pair but required two evaluation overlays. A test-only Alpine init created private workspace/outbox child directories, and stable ConfigMap `subPath` trust files required a broker remount after worker enrollment changed. Weakening the worker's private-directory checks or the broker's stable-file loaders would broaden filesystem and identity attack surfaces.

Production-oriented packaging needs two provider-neutral commands before managed custody or provider egress:

1. a released same-UID initializer that creates only the worker's private filesystem leaves; and
2. a long-running public-trust projector that validates an operator-governed source and publishes regular enrollment/CRL files without mounting workload private keys or granting Kubernetes API authority.

## Decision

### Runtime preparation

Add `pqcscan-worker init-runtime --workspace-directory DIR --outbox-directory DIR` backed by `internal/runtimeprep`.

- Both paths are mandatory, absolute, bounded, canonical and distinct. Root, whitespace-altered, relative, duplicate, file and symlink targets fail.
- The immediate parent must already exist as a stable directory. The command creates only the final leaf with mode `0700` and validates current-user ownership on Unix.
- Existing leaves are accepted only when they already satisfy the exact type, ownership, mode and containment contract. The command never repairs or chmods an unsafe existing path.
- If the second creation fails, a newly created empty first leaf is removed. Cancellation and path changes fail closed.
- The command reads no configuration content, target data, key, credential, tenant, policy or network authority and prints only `worker runtime ready`.
- Windows preserves portable path/type/containment behavior; service-SID ownership and ACL qualification remains required before Windows runtime support.

### Broker public-trust projection

Add `pqcscan-enrollment-projector project-broker-trust --plan FILE --interval-seconds N` and strict plan/bundle schemas 1.0.0.

The deployment-governed plan fixes:

- one atomic source bundle path;
- regular enrollment, optional CRL and public state output paths;
- exact trust domain and organization;
- a minimum accepted generation;
- whether a CRL is mandatory; and
- a bounded maximum last-known-good age.

The source is one bounded JSON bundle so enrollment, generation, validity and optional public CA/CRL change atomically. It contains no private key or credential. Validation requires:

- unique strict JSON, exact schema, monotonically increasing generation, canonical UTC issue/expiry, a maximum 24-hour bundle lifetime and current freshness;
- one exact organization and trust domain selected by the plan, with runner-role SPIFFE identities only and at most two fingerprints per identity;
- the existing strict workload authenticator's fingerprint, duplicate and SPIFFE validation;
- when required, exactly one public CA certificate with CRL-sign usage and one current, CA-signed X.509 CRL with a nondecreasing number; and
- no CRL fields when the plan disables CRL projection.

The projector publishes the CRL before enrollment, then writes public state. State binds generation, source-bundle expiry, the exact source bundle, enrollment output and optional CRL output to algorithm-labelled SHA3-384 digests. Same-generation changed content, generation rollback, CRL-number rollback, role/tenant substitution, malformed/expired material, corrupt state and projected-output tampering are terminal. Terminal failure withdraws enrollment/CRL authority. Source unavailability alone may retain exact digest-verified output only inside both the configured staleness bound and source-bundle expiry; after either bound, outputs are withdrawn. State persists the accepted floor across process restart when the deployment supplies durable state. The mandatory plan minimum remains an independent deployment floor.

All output and state are public metadata with mode `0640`. Publication is atomic per file. CRL-first ordering can temporarily deny more clients but never exposes new enrollment with an older CRL.

### Release and packaging boundary

Chart 0.4.1 remains pinned to v0.40.0 and must not invoke `init-runtime` or `project-broker-trust`. ADR 0102 prepares chart 0.5.0 to invoke `init-runtime` only from a matching independently verified 0.41 worker digest. The projector remains an optional stronger integration seam for authenticated generation-bound bundle distribution; it is not silently substituted by raw ConfigMap semantics. No automatic fallback to the ADR 0100 evaluation helper is allowed.

## Cryptographic agility

No new algorithm profile is introduced. Bundle and output identities reuse the registered SHA3-384 immutable-content digest. Workload fingerprints remain the registered SHA-384 enrollment profile, and CRL signature verification remains part of the registered X.509/TLS workload profile. Source mappings are updated so future algorithm replacement includes this projector.

## Consequences and limitations

- The unsafe evaluation filesystem initializer now has a released-command replacement in source.
- A broker can consume continuous regular public files while keeping strict application loaders and without accessing workload private keys or the Kubernetes API.
- Durable state and an accurately maintained minimum generation are deployment responsibilities; an ephemeral state file alone cannot close rollback across Pod loss.
- The bundle source still requires authenticated governance, immutable audit and operational distribution. This slice does not build that administration API.
- The commands are built but not yet in signed images. Kubernetes/OpenShift file ownership, multi-replica projection, state persistence, bundle distribution, update races, outage/recovery and upgrade behavior require the next matching-release qualification.

## Rejected alternatives

- Accept arbitrary ConfigMap symlinks in worker/broker application loaders.
- Chmod or replace unsafe existing workspace/outbox paths.
- Give the projector workload private-key mounts, service-account tokens, provider credentials, tenant selection, policy or posture authority.
- Publish enrollment before a required CRL.
- Accept unversioned bundles, caller-selected algorithms, changed same-generation content, generation/CRL rollback, unlimited last-known-good use or output tampering.
- Enable unreleased commands in chart 0.4.1 or fall back to the test helper when they are absent.
