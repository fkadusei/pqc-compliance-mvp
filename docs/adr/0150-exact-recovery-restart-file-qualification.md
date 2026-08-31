# ADR 0150: Exact recovery restart and file qualification

## Status

Accepted for `PQC-043C2A2C2B2C3B2B1` with source 0.81.0. Exact restart/file behavior is locally qualified against disposable PostgreSQL; live dependency outage recovery remains planned.

## Decision

Qualify the exact `recoveryruntime` graph with real PostgreSQL, managed-local accounts/session/password proof, private `0700`/`0600` file handoff and durable issuance. Reconstruct the complete graph between begin and completion, then require verified file deletion, CLOSED/SUCCESS and new-password acceptance with old-password denial. Bearer/password bodies remain outside database, output and audit.

## Consequences

Process reconstruction and file cleanup no longer depend on inference from component tests. PostgreSQL/provider/file outage recovery while the supervisor remains alive is still `C3B2B2`.
