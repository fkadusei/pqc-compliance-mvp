# ADR 0151: Live recovery supervisor PostgreSQL outage

## Status

Accepted for `PQC-043C2A2C2B2C3B2B2A` with source 0.82.0. PostgreSQL outage/recovery is locally qualified; provider/file failure recovery remains planned.

## Decision

Run the exact composed supervisor as a separate secret-free probe, stop only the project Docker PostgreSQL service, require the process to remain alive and readiness to close, restart PostgreSQL and require readiness recovery without process restart. Publish only `running`, `ready` and consecutive-failure count through an atomic `0600` status file. Canonicalize the macOS temporary handoff path before strict custody construction.

## Consequences

Database dependency recovery is observed rather than inferred. Provider/private-file failure injection remains `C3B2B2B`.
