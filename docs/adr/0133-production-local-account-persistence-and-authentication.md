# ADR 0133: Production local account persistence and authentication foundation

## Status

Accepted and implemented for `PQC-043C2A2B1` with source 0.64.0. The account, throttle, session-reference and audit foundations are built and exercised against disposable PostgreSQL. Production activation, browser routes, account mutation/recovery and deployment qualification remain unavailable.

## Decision

Production-managed local accounts use dedicated `web_production_local_*` tables and `localmanaged` provider/store methods. They never reuse the evaluation tables or adapter. Migration 033 adds organization-bearing account/principal/source keys, forced RLS and exact schema/profile constraints. Migration 034 removes global account-ID uniqueness to avoid a cross-tenant existence oracle and narrows the application role to column-level throttle updates. Principal mappings are immutable to the application role.

Installer authority may stage a named account with a screened production verifier and immutable subject/role mapping. Staged accounts cannot authenticate. This slice deliberately supplies no application transition to `ACTIVE`; `PQC-043C2A3` must prove the selected identity/profile and atomically activate it. The integration fixture uses the database administrator only to exercise the already-built active-account path and is not product activation authority.

Authentication normalizes bounded usernames, derives a domain-separated SHA3-384 source correlation from a server-observed address, locks tenant source/account rows under a serializable transaction and performs a real or dummy Argon2id verification. Five account failures or twenty source failures inside fifteen minutes block for five minutes. Public outcomes remain generic. Success resets account throttles, returns an opaque version-bound account reference and appends minimized audit. Resolution and use require the current exact active account, principal revocation version and credential version.

Passwords and source addresses never enter PostgreSQL, audit or errors. Stored verifier material is exact production Argon2id plus policy/blocklist metadata. No production HTTP listener, browser session creation, bootstrap capability, password change, disable/remove, recovery or MFA operation is added.

## Consequences

The production local path now has a tenant-isolated persistence and authentication core, but it cannot be selected as a working production login. `PQC-043C2A2B2` adds expected-version disable/remove, password change, recovery and session/principal revocation. `PQC-043C2A2C` later composes the complete lifecycle with a governed blocklist source and private browser listener. `PQC-043C2A3` remains the sole production activation boundary.
