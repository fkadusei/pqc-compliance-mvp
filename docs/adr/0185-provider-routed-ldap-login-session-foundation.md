# ADR 0185: Provider routed LDAP login and session foundation

## Status

Built and locally qualified for a controlled evaluation profile across the provider route, real OpenLDAP authentication and PostgreSQL session persistence. The HTTP handler is evaluation-only and no released listener, production trust/custody/admission resolver or customer directory is qualified.

## Context

ADR 0184 can mark an LDAP candidate TESTED but deliberately prevents activation because no runtime could serve that route. A safe runtime must never accept tenant, plane, provider, endpoint, trust, role or network authority from the login form. User and administrator authentication must remain on separate listener profiles. A stored session must stop working when the active provider route, stable directory authority, role mapping or revocation state changes, without selecting managed-local or another provider as an outage fallback.

## Decision

Add `internal/directorylogin` schema 1.0.0. A runtime is constructed for exactly one organization and one USER or ADMINISTRATION plane. It resolves the current route through `providermanagement.RouteResolver` on every login and session check and accepts only an exact ACTIVE external `ldap_v1` route. `DirectoryProviderConfigurationForRoute` projects that server-selected route into the existing directory contract. An `AuthenticatorResolver` must return an adapter with exactly equal configuration; browser values cannot select or substitute it.

Authentication accepts one request ID, lookup name, zeroable password and server-derived source digest. The existing directory provider performs admission, TLS, service bind, escaped lookup, stable-ID/group validation and user bind. The runtime sends a new `PrincipalRequest` containing only organization, provider/version/configuration/binding, plane, canonical `entryUUID` subject/groups, and authentication time to a deployment-owned `GovernanceResolver`. Login names, DNs, email, display names and raw directory content are absent. ADMINISTRATION requires exactly `organization-admin`; USER rejects organization-admin and platform-operator roles.

The runtime issues the registered session/CSRF correlations and persists only safe `web_sessions` metadata. A fixed `directory-identity` custody reference binds the session to exact provider and binding versions without storing a provider token. Every session use reloads the active route and asks governance to revalidate the stable subject, group-derived roles and revocation version. Route, role, membership or version changes fail closed and revoke only a session already labelled as directory-owned. Logout revalidates the exact directory session first. Provider or governance outage never selects fallback.

Add separate evaluation-only browser route sets. USER registers `/auth/ldap/login`; private ADMINISTRATION registers `/admin/auth/ldap/login`. Each has distinct `__Host-` form/session/CSRF cookie names because cookies are not port-scoped. One-use in-memory form intents bind the exact provider version, binding version and configuration digest observed at issuance; a route change rejects the form before LDAP access. Exact TLS/Host/Origin/Fetch Metadata, bounded body/concurrency, custom password-safe parsing, server-derived peer correlation, fixed return routes and generic errors are mandatory. The opposite-plane login route is absent from each mux.

Add a typed deployment-owned `RuntimeCapability` with exact organization, provider/version/configuration digest, plane, identity/runtime profiles, source, observation and maximum-five-minute expiry. The ordinary PostgreSQL store continues to deny LDAP activation. Only `NewWithProviderRuntimeCapabilities` can consult this source, and candidate cutover revalidates an exact fresh capability inside the transaction. A substituted or missing capability cannot activate LDAP.

No new cryptographic profile is introduced. The runtime reuses `directory-tls-server-auth-v1`, `directory-source-sha3-384-v1` and `opaque-random-sha3-384-v1`; algorithm selection remains server/protocol controlled.

## Consequences and next work

The repository now proves both access-plane route/cookie/role separation, real encrypted OpenLDAP login, stable governance projection, PostgreSQL session creation, revalidation, revocation, logout, default activation denial and capability-authorized atomic route activation. This is not a deployed or production-qualified login service.

Before production use, add approved trust/service-credential/admission/session-governance sources, durable production form intent custody, capability status projection into the private API/UI, packaged separate public/private listeners, HA/rotation/outage recovery and live customer evidence. The React UI therefore still displays LDAP activation as unavailable. The next bounded directory slice removes or isolates the linked optional NTLM/MD4 dependency before Samba and Windows Active Directory compatibility work.
