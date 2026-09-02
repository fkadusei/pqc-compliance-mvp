# ADR 0128: Installer bootstrap and atomic production identity activation

## Status

Accepted for the managed-local installation path and partially superseded by ADR 0164. Adjacent bootstrap-state validation is implemented by `PQC-043C2A1`; managed-local persistence, proof and activation are now built. Existing local evaluation activation is not production bootstrap. External providers are configured and enabled later by current private administrators, not by installer bootstrap.

## Decision

Production administration starts in a narrow lifecycle: `UNINITIALIZED`, `INSTALLER_BOOTSTRAP`, `IDENTITY_STAGED`, `IDENTITY_PROVEN`, then `PRODUCTION_ACTIVE`. Installer bootstrap uses one-use short-lived local/private authority and exposes only managed-local administrator-group staging, assurance/recovery proof and exact activation. It cannot configure external identity or access customer evidence, policy, scans or remediation.

Activation binds exact staged version/digest, real identity proof, immutable mappings, configured assurance and recovery readiness. It atomically consumes bootstrap authority, revokes setup sessions, closes setup routes and audits activation. Provider failure never reopens bootstrap or another identity profile. Recovery is a separate ceremony under ADR 0130.

## Consequences

The initial managed-local administrator group can later configure external providers without installer authority or a permanent production backdoor. Later provider staging, testing and enablement follow ADR 0164 and are not bootstrap transitions.
