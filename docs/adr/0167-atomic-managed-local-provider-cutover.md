# ADR 0167: Atomic managed-local to external-provider cutover

## Status

Accepted and implemented for source 0.96.0 as `PQC-043C2B3C1`. This is a durable cutover authority exercised against disposable PostgreSQL, not a deployable external login path. External-to-external migration, runtime route consumption, external administrator principals, private HTTP/UI adapters and production sessions remain planned.

## Context

Source 0.95.0 persists tested OIDC/SAML candidates but deliberately prevents activation. The first safe transition must replace the installed managed-local binding without partial provider state, session continuity under the wrong provider, automatic fallback or installer authority. It must retain one bounded explicit rollback path while production external sessions/listeners are still absent.

## Decision

Migration 064 adds one forced-RLS current binding per organization/access plane and immutable transition receipts. `providermanagement.Binding`, `RollbackRequest`, `Service.Enable` and `Service.Rollback` plus `postgres.Store` implement managed-local-to-tested-external enablement and explicit external-to-managed-local rollback.

Enablement revalidates the current managed-local administrator, exact active managed-local configuration version, tested unexpired candidate, optional current policy evidence and empty plane binding in one serializable transaction. It activates the candidate, inserts the binding with a maximum thirty-minute rollback window, revokes active managed-local sessions for the selected plane, writes the transition receipt and safe audit, or commits nothing.

Rollback revalidates the same authority, exact active candidate/binding/previous managed-local version and unexpired window. It disables the external candidate, restores the managed-local binding, revokes matching external sessions and writes the receipt/audit atomically. It never runs because of provider outage. Exact retries use immutable receipts without comparing later wall-clock time; changed or stale retries conflict.

Database triggers require candidate and binding changes to match immutable transition receipts. The application cannot directly activate a candidate or modify transition history. The durable binding is not yet consumed by a production listener, so source 0.96.0 does not expose or operate external login.

## Consequences

PQCScan now has an all-or-nothing database transition from its installed baseline to one tested external provider and a deliberate bounded rollback. Existing sessions cannot silently survive the provider change.

`PQC-043C2B3C2` must add external-to-external cutover plus the route-authority projection needed by later listeners and external administrator principals without using managed-local as outage fallback. `PQC-043C2B3D` then adds private UI and automation clients.
