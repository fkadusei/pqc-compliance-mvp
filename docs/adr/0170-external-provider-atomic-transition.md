# ADR 0170: External-provider atomic transition and rollback

## Status

Accepted and implemented for source 0.99.0 as `PQC-043C2B3C2B2`, completing the B3C backend cutover track. No private UI/API adapter, production session issuer/listener or live-provider qualification is added.

## Context

The active route resolver and current federated administrator authority make it possible to replace one external provider without retaining managed-local control. The previous provider must be disabled at a new exact restorable version, old sessions must be revoked, and rollback must not select arbitrary history.

## Decision

Migration 065 labels each binding rollback target as installed managed-local or external candidate and extends guarded candidate/binding transitions. External enablement locks the current binding, requires the current external session authority and exact active provider version, disables that provider, activates the tested replacement, records the disabled version as the sole rollback target, advances the binding, revokes old-provider sessions and writes transition/audit atomically.

External rollback requires the exact binding, active replacement, disabled previous candidate/version and unexpired window. It disables the replacement, reactivates the exact prior candidate at a new version, advances the binding, revokes replacement sessions and records receipt/audit all-or-none. Deferred triggers bind active, disabled, restored and binding states to the transition outcome. Exact replay returns the original result after self-revocation; changed replay conflicts. Provider outage never initiates migration or rollback.

## Consequences

The backend now supports managed-local to external and external to external transitions with one exact bounded rollback target and strict current-provider route resolution. The private UI/automation adapters remain `PQC-043C2B3D`; production OIDC/SAML sessions/listeners/custody remain B4.
