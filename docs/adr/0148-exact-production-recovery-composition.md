# ADR 0148: Exact production recovery composition

## Status

Accepted and implemented for `PQC-043C2A2C2B2C3B1` with source 0.79.0. Composition is built/cloud-free tested; private TLS/browser/outage qualification remains planned.

## Decision

`internal/recoveryruntime.New` is the only composition seam. It accepts one production-administration managed-local binding and server configuration, then wires the tenant-bound PostgreSQL store, managed-local provider, private file handoff, activator, coordinator, workflow, reconciler/supervisor, session authority, form issuer, handler and isolated private mux. Public-user, inactive, substituted, incomplete or out-of-bound configuration fails. It opens no listener and adds no fallback.

## Consequences

The disposable qualification harness can exercise the same graph intended for later packaging. Actual TLS/browser, restart, file and dependency recovery evidence remains `PQC-043C2A2C2B2C3B2`.
