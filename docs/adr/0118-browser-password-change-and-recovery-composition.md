# ADR 0118: Browser password change and one-use recovery composition

## Status

Accepted and implemented for `PQC-043C1C2` in source version 0.55.0. The evaluation-only local password-change and recovery browser paths, operator recovery initiation, fresh-session behavior and real Chrome/PostgreSQL lifecycle are locally qualified. Governed administrator add/disable/remove UI remains `PQC-043C1C3`; production local passwords and MFA remain unavailable.

## Context

ADR 0116 built versioned password-change and recovery persistence without exposing a supported caller. A password could be changed only through provider tests, and beginning recovery manually would make an account non-authenticating without a browser completion route. The next slice must expose both workflows without adding first-browser authority, a self-service recovery lookup, a generic settings endpoint, reusable secret storage or a second session model.

## Decision

### Closed local routes and form kinds

The explicit `local_password_evaluation_v1` profile adds:

- `GET/POST /auth/local/password` for an authenticated current-password change; and
- `GET/POST /auth/local/recover` for completion of an operator-initiated recovery.

OIDC mode returns not found for both. Each GET issues the existing independent 256-bit form token and HttpOnly Strict binding cookie, stores only their domain-separated digests in the bounded evaluation memory form store and uses `Referrer-Policy: same-origin`. POST retains the exact origin, optional same-origin Fetch Metadata, URL-encoded media, one-value allowlist, 4-KiB body, one-use intent, body zeroing and whole-request Argon2 semaphore from ADR 0115.

The password-change intent additionally binds the current session digest plus exact credential and lifecycle versions observed at form issue. Public login, activation and recovery intents cannot carry session/version authority.

### Authenticated password change and atomic session rotation

Password-change GET and POST both require the current opaque session and the matching session CSRF cookie. The server derives organization, subject and account ID from the session and non-secret local custody reference, reloads current account state, and never accepts those fields from the form.

POST accepts only `form_token`, `current_password`, `new_password` and `confirm_password`. It constant-time compares the two new-password submissions, derives the login-source correlation from the directly authenticated TLS peer and invokes the ADR 0116 provider with exact account, subject, credential and lifecycle versions. Current-password failure, new-password reuse, policy failure, stale state, throttle and account failure share one public authentication error.

Successful verifier replacement advances credential, lifecycle and principal revocation versions. The BFF then uses the existing versioned session-store `Rotate` operation to replace the current session and CSRF digests atomically with a fresh local account reference. The old cookie no longer locates a session. If session rotation fails after the committed password change, cookies are cleared and the user must sign in with the new password; the password is never rolled back or logged.

### Installer/operator-owned recovery initiation

`pqcscan-db begin-local-admin-recovery` requires organization, immutable account ID, exact expected lifecycle version and one clean absolute new recovery-output file in an existing private non-symlink directory. It generates a 256-bit OS-CSPRNG bearer, writes it once with exclusive `0600` creation, stores only its purpose-labelled SHA3-384 digest with a maximum 30-minute expiry, advances lifecycle and revocation versions and makes the account `RECOVERY_PENDING`. Database failure removes only the newly created output file. Output contains no account, organization or bearer.

The operation can deliberately recover a final administrator because installer authority and the private recovery file are the recovery mechanism. Lost or expired authority can be reissued from the new expected version; each reissue invalidates the earlier bearer. Existing sessions are invalid immediately when recovery begins.

### Recovery completion and fresh session

Recovery completion is not authenticated by an existing session. Its exact fields are `form_token`, `username`, `recovery_token`, `new_password` and `confirm_password`. The one-time form protects the browser request, but only the separately delivered recovery bearer authorizes the account transition. Unknown user, wrong/expired/replayed bearer, mismatch, malformed password and account state return the same authentication failure.

Successful completion consumes recovery authority, installs a fresh registered Argon2id verifier, advances credential/lifecycle version, returns the account to `ACTIVE` and creates a new ordinary opaque session. Recovery never accepts tenant, account ID, role, provider, redirect URL or session authority from the browser.

### Persistence and cryptography

No migration or new product cryptographic use is required. Migration 030 already stores the necessary versioned lifecycle and purpose-labelled recovery digest. Existing registered `argon2id-rfc9106-evaluation-v1` and `opaque-random-sha3-384-v1` profiles remain unchanged. Password, activation and recovery bodies remain memory/private-file only and absent from PostgreSQL, session metadata, audit, reports and command output.

## Consequences

- Local evaluation administrators can rotate a disclosed password without deleting the organization.
- An operator can start and a browser can complete recovery without exposing a password or recovery value on the command line.
- Old sessions fail immediately after password change or recovery initiation; successful completion yields a fresh session.
- Pending form state remains evaluation memory-only and closes on web restart. Durable recovery digest state remains safely completable through a newly issued browser form.
- The initial server-rendered forms remain intentionally small. React administration styling and governed peer-admin operations are separate work.
- The path is locally qualified evaluation identity only, not production password authentication or MFA.

## Rejected alternatives

- **Email a recovery link from PQCScan:** owner/notification delivery and recipient verification are not yet built and would create a new secret-delivery boundary.
- **Allow unauthenticated self-service recovery initiation:** permits account enumeration and denial-of-service lockout.
- **Use the existing session as recovery authority:** a compromised session could reset its own credential without the independent operator ceremony.
- **Keep the old session after password change:** preserves stolen-session access after the credential is rotated.
- **Accept account or expected versions in hidden fields:** lets browser-controlled data participate in authority.
- **Persist browser form tokens for restart:** expands bearer custody without need; users can safely request a new form.
- **Add a generic account settings JSON endpoint:** bypasses exact form, secret handling, version, CSRF and audit boundaries.
