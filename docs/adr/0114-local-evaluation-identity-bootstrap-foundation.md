# ADR 0114: Local evaluation identity bootstrap foundation

## Status

Accepted and implemented for `PQC-043C1A` in source version 0.52.0. The verifier, installer CLI, migration 029 and full disposable PostgreSQL lifecycle are locally qualified. Browser activation/login/session composition remains `PQC-043C1B`; no production identity or password profile is qualified.

## Context

ADR 0113 requires local username/password for controlled lower environments while production uses an explicitly selected organization identity provider. Building a login form before proving credential storage, activation concurrency, throttling, RLS, crypto agility and installer bootstrap would expose passwords to an unqualified HTTP path and risk first-browser takeover.

The first implementation therefore needs a complete non-HTTP authority foundation that supports multiple administrators, one-use activation, slow salted password verification, generic authentication failures, account/source throttling, current-session account validation and safe installer handoff without adding a local-password fallback to the existing OIDC BFF.

## Decision

### Deliberate `C1A`/`C1B` split

`PQC-043C1A` builds the credential/bootstrap foundation and CLI. `PQC-043C1B` will add TLS-only browser activation/login forms and compose successful results into the existing opaque-cookie/session boundary. Until `C1B`, no ordinary browser route can submit or verify a local password.

### Evaluation-only adapter

`internal/identityprovider/localpassword` is selected only in `webaccess.ModeEvaluation`. Production construction returns unavailable and cannot fall back. The adapter is separate from OIDC token custody and produces a non-secret `local-account:<account_id>` session-validation reference whose version is the active credential version. It does not fabricate OAuth tokens.

### Crypto-agile password verifier

The registered product use case `local-password-verification` binds profile `argon2id-rfc9106-evaluation-v1` to:

- Argon2id, 19 MiB memory, two iterations, one lane and 32 output bytes;
- a fresh 16-byte OS-CSPRNG salt per activation;
- NFC-normalized full passwords between 15 and 128 Unicode code points and at most 1024 UTF-8 bytes;
- control-character rejection and a bounded common/context password blocklist; and
- constant-time derived-value comparison.

Plaintext passwords are represented by a redacted, caller-destroyable type and copied before normalization so cleanup cannot overwrite caller material or accidentally erase the live verifier input. Fast content digests, reversible encryption and tenant-selected parameters are forbidden. A successor requires a migration/schema/profile and rehash only after successful authentication; no fallback is allowed.

### Installer-owned one-use activation

`pqcscan-db provision-local-admin` requires an already-provisioned organization plus immutable account ID, normalized local username, application subject and a clean absolute activation-output path. The command:

1. generates a 256-bit OS-CSPRNG activation bearer;
2. writes it once to a new file in an existing private non-symlink directory with mode `0600`;
3. stores only its purpose-labelled SHA3-384 digest and a maximum 30-minute expiry;
4. creates a separate immutable application-subject/role mapping; and
5. emits only a non-secret completion message.

The command never accepts a password argument. Failure removes only the newly created activation file. Multiple invocations with distinct account IDs/usernames create multiple organization administrators. No first-browser authority, local superuser or platform role is created.

An exact pending account/principal may be provisioned again with a new activation output. PostgreSQL atomically replaces only the activation digest/expiry, resets activation failures and appends `local_identity.activation_reissued`; the earlier bearer immediately fails. Active accounts or changed username/subject/roles conflict. This is the bounded operator recovery for an expired or lost pre-activation file.

### Persistence and tenant isolation

Migration 029 adds:

- `web_local_accounts`: pending/active/disabled state, algorithm-labelled verifier, activation digest/expiry, credential version and bounded account failures;
- `web_local_principals`: immutable account-to-application-subject/sorted-role/revocation mapping; and
- `web_local_login_sources`: organization-scoped domain-separated SHA3-384 source correlation and bounded failures.

All tables use forced RLS and organization-bearing keys. Principals are INSERT/SELECT-only for the runtime role. Password and activation bearer columns do not exist. Account and source state may update only through repository operations; DELETE/TRUNCATE/trigger/reference authority is revoked.

### Authentication and throttling

Authentication uses the server-bound organization, normalized username, redacted password, pseudonymous source digest and server UTC. The PostgreSQL transaction locks source and account state, performs exactly one Argon2id verification against the real record or an in-memory dummy record, and returns the same public authentication error for unknown, malformed, wrong, blocked or inactive accounts.

Five account failures in a 15-minute window block that account for five minutes. Twenty source failures block the source for five minutes. The source is stored only as a domain-separated digest, not a raw address. A successful login resets the account counter but does not erase aggregate source failures. The browser layer must still apply bounded request/body/concurrency controls in `C1B`.

Activation is transactionally single-winner. A maximum ten failed activation attempts is retained; expiry, replay, wrong token, unknown account and already-active state return the same authentication failure. Successful activation atomically installs the verifier, erases activation authority, advances credential version and appends safe audit.

### Session and governance seam

Successful authentication returns one current governed principal and versioned local-account reference. `ResolveSession` re-reads the active immutable mapping. `ValidateSession` requires the exact organization, local provider, account ID, active state and credential version. Future disablement/password/role changes can therefore advance credential/revocation state and close existing sessions without retaining password material.

## Consequences

- Multiple local evaluation administrators can be safely pre-provisioned by the deployment operator.
- Credential material is not accepted through the browser yet; that remains the next slice.
- The repository now has one new evaluation cryptographic use and three new forced-RLS tables.
- PostgreSQL/CLI integration proves activation concurrency, replay denial, multiple admins, login, account blocking/recovery, unknown-user generic errors, RLS, session validation and password/activation canaries.
- The static development bearer remains separate; it is not silently replaced or used as a local password.
- Password change, disablement, administrator add/remove UI, last-admin protection, post-activation recovery, MFA, production directory identity and browser login remain planned.

## Rejected alternatives

- **Create the first account from an unauthenticated web page:** first-launch takeover risk.
- **Pass an initial password on the CLI:** leaks through history/process inspection and couples installer to verifier policy.
- **Store an encrypted password:** unnecessary reversible credential custody.
- **Use SHA-256/SHA3 directly as the verifier:** enables inexpensive offline guessing.
- **Represent local login with fabricated OAuth tokens:** corrupts token-custody semantics.
- **Skip source/account throttling until the browser slice:** leaves the core repository unsafe for future callers.
- **Store roles in the password verifier row:** collapses credential verification and governance mapping.
