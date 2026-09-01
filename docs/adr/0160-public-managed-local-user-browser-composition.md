# ADR 0160: Public managed-local ordinary-user browser composition

## Status

Accepted and implemented for `PQC-043C2A2D2` with source 0.91.0 and migration 058. The public activation/login/session/logout handler, no-listener composition, durable one-use form authority, disposable PostgreSQL lifecycle and real Chrome transport are built and locally exercised. A released public listener, protected invitation delivery, HA/load/supported-browser breadth and production qualification remain planned.

## Decision

An active production-user `local-managed` binding constructs one public handler graph. It exposes only `/auth/local-managed/activate`, `/auth/local-managed/login`, `/auth/session` and `/auth/logout`. The public mux cannot accept an administration binding and registers no `/admin/*`, installer activation, recovery-begin, disable or remove handler. The existing password-change and recovery-completion route contracts remain unregistered until their separately governed public compositions are completed.

GET activation/login issues a maximum-ten-minute form token and browser binding. Migration 058 stores only their purpose-labelled digests plus tenant, kind, random request ID and chronology under forced RLS. Form consumption is atomic, single-winner and database-immutable; wrong tenant, kind, binding, time or replay fails before password work. No username, password, invitation capability, cookie or request body enters the form table.

Activation accepts exactly form token, invitation ID, one-use activation capability and confirmed caller-chosen password. Tenant, account, username, immutable subject and roles remain server-owned by the invitation. Login accepts exactly form token, username and password. Both use the production Argon2 provider and one-through-four request concurrency bound. Password and capability buffers are cleared or destroyed and every failure is generic.

Only canonical ordinary roles may establish a public session. Organization-administrator and platform-operator credentials are rejected after password verification and before session creation. Sessions use distinct host-only Secure SameSite-Strict `__Host-pqcscan-user-session`, `__Host-pqcscan-user-csrf` and `__Host-pqcscan-user-form` cookies. Every session request reloads the digest-located PostgreSQL record, current managed-local principal, ordinary-role provenance, credential/revocation-bound custody reference and expiry. Logout requires exact same-origin CSRF and revokes before clearing cookies. Private-plane cookie names are ignored; a renamed private session still fails the ordinary-role check. The private administration session authority independently requires the administrator role, so a renamed public session cannot grant administration.

The handler currently requires direct HTTPS with an exact configured host and rejects forwarded or browser-supplied identity headers. Trusted gateway/listener packaging remains a later deployment qualification and cannot create identity authority. The existing correlation and production Argon2 profiles are reused; no new cryptographic algorithm is introduced.

## Consequences

Organizations can now exercise an ordinary managed-local user from invitation through real browser activation, session, logout and later password login without an external IdP. Public/private route and cookie authority is closed in code, while physical separate-process/listener deployment, distinct operational key domains, invitation delivery, password-change/recovery UI, browser breadth and production evidence remain open. Active forms are bounded, but consumed/expired form retention and cleanup must be governed before high-volume listener packaging. The next identity slice is `PQC-043C2B1`, a closed OIDC/SAML-brokered proof producer and disposable OIDC baseline.
