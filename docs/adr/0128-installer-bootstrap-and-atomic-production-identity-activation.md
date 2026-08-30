# ADR 0128: Installer bootstrap and atomic production identity activation

## Status

Accepted. Adjacent bootstrap-state validation is implemented by `PQC-043C2A1`; persistence, proof, authority and activation remain planned. Existing local evaluation activation is not production bootstrap.

## Decision

Production administration starts in a narrow lifecycle: `UNINITIALIZED`, `INSTALLER_BOOTSTRAP`, `IDENTITY_STAGED`, `IDENTITY_PROVEN`, then `PRODUCTION_ACTIVE`. Installer bootstrap uses one-use short-lived local/private authority and exposes only provider stage/test, first-admin mapping, assurance/recovery proof and exact activation. It cannot access customer evidence, policy, scans or remediation.

Activation binds exact staged version/digest, real identity proof, immutable mappings, configured assurance and recovery readiness. It atomically consumes bootstrap authority, revokes setup sessions, closes setup routes and audits activation. Provider failure never reopens bootstrap or another identity profile. Recovery is a separate ceremony under ADR 0130.

## Consequences

The first administrator can configure local or external identity without a permanent production backdoor. Provider staging, proof receipts, activation persistence and recovery remain implementation work.
