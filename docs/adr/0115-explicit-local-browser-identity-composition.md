# ADR 0115: Explicit local browser identity composition

## Status

Accepted and implemented for `PQC-043C1B` in source version 0.53.1. The evaluation-only local activation, password login, opaque-session composition and restart lifecycle are locally qualified with PostgreSQL, TLS and real-browser POST evidence. This is not a production password profile, MFA, account recovery or complete administrator lifecycle.

## Context

ADR 0114 built installer-owned activation, Argon2id verification, throttling, forced-RLS accounts and versioned local session references without exposing a browser password route. The next slice must allow a pre-provisioned administrator to activate and sign in while preserving the existing BFF/session boundary. Reusing the OIDC redirect/token contract would either fabricate OAuth tokens or create implicit fallback. A stateless form token, browser-selected tenant, unbounded password hashing or a first-browser setup route would create takeover, CSRF and denial-of-service paths.

## Decision

### Closed profile selection

`pqcscan-web` configuration schema 1.1.0 requires exactly one deployment-owned identity profile:

- `oidc_authorization_code_pkce_v1`, with complete OIDC/governance/intent/token-custody configuration and no local identity configuration; or
- `local_password_evaluation_v1`, with one exact organization, bounded local form state/concurrency, empty OIDC/governance configuration and no OIDC client-secret requirement.

The browser cannot select or combine profiles. Local mode is rejected outside evaluation. OIDC adapters, local adapters, intent stores and custody providers cannot be mixed, and provider failure never activates another profile. There is no fallback.

### One-time browser-bound forms

Local mode owns `GET/POST /auth/login` and `GET/POST /auth/local/activate`. GET issues independent 256-bit OS-CSPRNG form and HttpOnly binding values, stores only their domain-separated SHA3-384 digests in a bounded evaluation memory adapter and returns a no-store server-rendered form. Each intent is fixed to login or activation, one return-route identifier, provider, issue time and maximum ten-minute expiry. Consume requires the exact hidden token, Strict `__Host-` binding cookie, kind and server time and has one concurrent winner.

POST accepts only exact `application/x-www-form-urlencoded`, one value per allowlisted field, no query, exact same origin, same-origin fetch metadata when supplied and at most 4 KiB. Unknown/duplicate/empty fields, wrong media, cross-origin requests, stale/replayed/binding-substituted forms and oversized bodies fail before identity verification. Password and activation strings are dropped from parsed values as soon as redacted provider types are created; bodies are zeroed and never logged, audited or persisted.

The global browser response policy remains `Referrer-Policy: no-referrer`, but the two local credential forms override it with `same-origin`. Under the Fetch form-navigation algorithm, `no-referrer` serializes the POST `Origin` as `null`; both Chrome and Safari therefore failed the exact-origin check before credential verification even with a trusted certificate. `same-origin` preserves the exact HTTPS Origin for the same-origin form POST while still suppressing referrer information on cross-origin navigation. The one-time form token, independent HttpOnly binding cookie, SameSite Strict, exact Origin and optional Fetch Metadata checks all remain required. Version 0.53.1 adds a permanent real-Chrome login regression that asserts the header, cookie, field set and redirect against PostgreSQL.

### Bounded verification and generic failure

One handler semaphore, fixed by operator configuration from one through 64, covers the entire local POST lifecycle: parse, one-time intent consume, Argon2id activation/authentication and session creation. Saturation returns a generic bounded retry response without beginning verification or consuming the form. The source address comes only from the directly authenticated TLS connection and is transformed through the registered pseudonymous source digest. Authentication, activation, password-policy, account state and throttle failures share one public response.

### Shared opaque-session boundary without OAuth fabrication

Successful activation or login supplies the installer-governed principal and `local-account:<account_id>` credential-version reference from ADR 0114. The BFF issues the same Secure Strict opaque session and CSRF cookies and persists the same safe forced-RLS session metadata used by OIDC. On every request it reloads local principal/revocation authority and validates the exact active account/provider/credential version. Logout revokes session metadata; there is no local token body or custody entry to delete. OIDC sessions continue to require live token custody. A local web-process restart reconstructs the provider from PostgreSQL and retains valid sessions; pending form intents intentionally do not survive restart.

### Presentation boundary

The first forms are minimal server-rendered HTML under the existing no-store, no-frame, self-form-only CSP. They contain no organization, role, provider endpoint, secret reference or activation value. Visual integration with the React design system remains separate styling work and cannot move password handling into React storage or browser-generated authority.

## Consequences

- A deployment operator can provision an account, hand the one-use activation file to its intended administrator through approved temporary custody, and the administrator can activate and sign in through TLS.
- Multiple administrators work because authority remains in migration 029 principal mappings rather than a singleton bootstrap account.
- Local sessions survive a web-process restart without OAuth token custody because their exact versioned account reference is non-secret and revalidated in PostgreSQL.
- OIDC behavior is unchanged except for the explicit schema-1.1 profile selector; old 1.0 configuration must be deliberately upgraded.
- Local form responses deliberately use `same-origin` referrer policy; all other BFF responses retain `no-referrer`.
- Pending local form intents are evaluation memory state and fail closed on restart. Activation authority remains reissuable through the installer command.
- Password change, disablement, post-activation recovery, administrator add/remove, last-active-administrator protection and MFA remain `PQC-043C1C/C3`.

## Rejected alternatives

- **Implement local password as fake OIDC tokens:** corrupts custody and provider semantics.
- **Show both login methods and let the browser choose:** creates downgrade/fallback behavior.
- **Use only a double-submit cookie:** lacks one-time server consumption and bounded intent capacity.
- **Derive tenant or role from form fields:** permits authority substitution.
- **Release concurrency before Argon2:** leaves the expensive verifier unbounded; an adversarial test exposed and prevented this implementation error.
- **Persist form or activation bearers for restart:** expands secret custody unnecessarily.
- **Put password logic in React:** increases browser persistence, telemetry and supply-chain exposure.
