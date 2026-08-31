# ADR 0154: Group-first production administrator authority

## Status

Accepted and implemented for `PQC-043C2A3A` with source 0.85.0. The provider-neutral contract, migrations 044-046, PostgreSQL lifecycle and local effective-role resolver are built and locally exercised. No bootstrap credential, identity proof receipt, group activation route, production listener or production qualification is added.

## Decision

Production organization-administrator authority belongs to one organization-scoped governed group, never to the installer or a permanently privileged first account. The first administrator is the initial member of that group. The built group ID and application role are fixed as `organization-administrators` and `organization-admin`; display names cannot grant authority.

One immutable authority source is staged: `LOCAL_MEMBERSHIP` bound to `local-managed`, or `EXTERNAL_PROVIDER_GROUP` bound to one exact provider ID and stable external group identifier. Browser fields, mutable display names, wildcard/regular-expression mappings, target content and unvalidated provider claims cannot select the source. External provider login and claim validation remain later adapter work.

Local group staging atomically binds one exact staged account and subject. While staged, only the future installer-bootstrap service may submit membership mutations. Once active, the persistence boundary accepts mutations only from a currently active member of that same group. Every request binds exact group and membership versions, has one secret-free replay receipt and safe audit, and advances both versions. Local membership change also advances the affected principal revocation version. Active final-member removal fails under row locks, and concurrent removals cannot both succeed. Effective administrator roles are derived only from the active group, active membership and active local account; the legacy account `roles_json` value is not group authority.

All records are organization-bearing and forced-RLS. The application role cannot alter source authority or stored receipts and has only column-specific group/membership updates. The separately governed database administrator retains controlled tenant cleanup authority; this is not application authority.

## Consequences

An installer can leave after activation without affecting service operation, and organizations can rotate administrators through group membership. The current executable group remains staged because proof receipts and atomic production activation are not yet implemented. Existing direct-role managed-local paths remain evaluation fixtures and cannot satisfy future production activation. Break glass remains a separate actor and authority under ADR 0130.
