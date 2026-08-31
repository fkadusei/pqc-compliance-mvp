# ADR 0139: Production local private route contract

## Status

Accepted and implemented for `PQC-043C2A2C2A` with source 0.70.0. Route/control derivation is built/cloud-free tested; HTTP handlers and activation remain unavailable.

## Decision

An active `local_managed_v1` binding derives a fixed POST-only route set. User plane receives login, password change and recovery completion only. Administration receives those plus recovery begin, disable and remove; every administration route is private-only. All bodies remain 4 KiB and one-time-form bound. Password change and every administrator mutation require session, CSRF and current-password step-up. Recovery begin alone requires `PRIVATE_ONE_TIME_FILE` capability handoff. No browser input selects plane, provider, route class or handoff.

Evaluation, external-provider, inactive and mismatched bindings cannot construct this route set. This contract registers no handler, opens no listener and emits no capability.

## Consequences

`PQC-043C2A2C2B2` will implement handlers and disposable production-profile web qualification against this exact contract. Activation remains `PQC-043C2A3`.
