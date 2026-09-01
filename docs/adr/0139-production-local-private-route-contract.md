# ADR 0139: Production local private route contract

## Status

Accepted and implemented for `PQC-043C2A2C2A` with source 0.70.0, then amended by ADR 0160/source 0.91.0 to add ordinary-user activation to the public credential route set. Private route/control derivation remains unchanged. This ADR itself registers no handler.

## Decision

An active `local_managed_v1` binding derives a fixed POST-only credential route set. User plane receives ordinary-user activation, login, password change and recovery completion. Administration receives login/password/recovery completion plus recovery begin, disable and remove; every administration route is private-only. All bodies remain 4 KiB and one-time-form bound. Password change and every administrator mutation require session, CSRF and current-password step-up. Recovery begin alone requires `PRIVATE_ONE_TIME_FILE` capability handoff. No browser input selects plane, provider, route class or handoff. ADR 0160 implements only the public activation/login/session/logout subset; the remaining public credential ceremonies stay separately queued.

Evaluation, external-provider, inactive and mismatched bindings cannot construct this route set. This contract registers no handler, opens no listener and emits no capability.

## Consequences

Private recovery handlers and browser qualification were added by ADRs 0145–0153. ADR 0160 adds the ordinary-user public handler without registering private routes. Released separated listeners and remaining credential ceremonies remain later work.
