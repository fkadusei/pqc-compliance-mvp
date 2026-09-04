# ADR 0168: Strict active-provider route resolution

## Status

Accepted and implemented for source 0.97.0 as `PQC-043C2B3C2A`. This is a server-side resolver contract and PostgreSQL adapter, not a listener, login handler or production provider session.

## Context

Source 0.96.0 persists one current provider binding but no runtime reads it. Login components need one provider-neutral, tenant-and-plane-bound answer without receiving the retained rollback target or inventing fallback behavior.

## Decision

Add `providermanagement.RouteSelection` and `RouteResolver`. The caller supplies organization and access plane only after trusted host/gateway routing. The resolver returns either the installed managed-local baseline or the exact active external candidate, provider/binding versions, profile, algorithm-labelled configuration digest and defensive configuration copy. It never returns previous-provider data as fallback.

`postgres.Store.ResolveActiveProviderRoute` establishes forced-RLS tenant context. With no materialized binding it resolves the active installed managed-local configuration. With a managed-local rollback binding it resolves that exact version. With an external binding it requires the matching candidate to be `ACTIVE`, version-equal, plane-equal and digest-valid. Missing, cross-tenant, mismatched or corrupt state fails closed without consulting the previous provider.

## Consequences

Future separated listeners have one strict source of route authority. Disposable PostgreSQL proves baseline, external and restored resolution. No HTTP route consumes it yet. `PQC-043C2B3C2B` must add external-to-external mutation and current external-administrator authority; B3D/B4 compose private clients and production sessions.
