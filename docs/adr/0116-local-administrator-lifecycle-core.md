# ADR 0116: Local administrator lifecycle core

## Status

Accepted and implemented for `PQC-043C1C1` in source version 0.54.0. Migration 030, provider/store lifecycle contracts and operator status/disable/remove commands are locally qualified against disposable PostgreSQL. Browser password change and recovery completion remain `PQC-043C1C2`; authenticated administrator management remains `PQC-043C1C3`.

## Context

The evaluation local identity path can provision, activate and authenticate multiple administrators, but it could not rotate an exposed password, disable an account, remove verifier material or recover a disabled credential. Manual UI testing demonstrated that the only safe response to a disclosed development password was deleting the entire disposable organization. Implementing all lifecycle, browser recovery and administration UI authority in one change would combine deployment-operator recovery, self-service secret handling and organization-admin mutation boundaries.

## Decision

### Deliberate C1C decomposition

- `C1C1` builds persistence and provider contracts, safe operator status/disable/remove commands, recovery/password-change core operations, session-version invalidation and final-active-admin concurrency protection.
- `C1C2` will expose one-time browser recovery and current-password change forms through the existing local profile.
- `C1C3` will expose governed administrator add/disable/remove operations through domain-specific BFF/admin UI contracts with expected version and future step-up.

Recovery initiation is not exposed by the CLI in C1C1: doing so would place the account in `RECOVERY_PENDING` while no supported browser route exists to complete it. The core is exercised directly through provider/PostgreSQL tests until C1C2 closes that path.

### Versioned lifecycle states

Migration 030 adds a positive `lifecycle_version` and states `RECOVERY_PENDING` and terminal `REMOVED`. Every password, recovery, disable or removal mutation advances lifecycle version. Password change, disable and removal also advance credential version and principal revocation version, invalidating existing sessions by both independent checks. Beginning recovery immediately advances lifecycle and revocation and makes the account non-authenticating; successful one-use recovery replaces the verifier, advances credential/lifecycle version and returns it to `ACTIVE`.

`REMOVED` is terminal. It retains only bounded identity/audit metadata while erasing verifier salt/digest/parameters and every activation/recovery authority field. It cannot be recovered or reprovisioned under the same immutable account identity.

### One-use recovery authority

Recovery uses the existing `opaque-random-sha3-384-v1` correlation profile with a distinct `local-recovery` purpose, 256-bit OS-CSPRNG bearer, purpose-labelled SHA3-384 digest, maximum 30-minute expiry and ten-failure ceiling. Bearer bodies never enter PostgreSQL, audit, output or logs. Exact completion installs the fixed registered Argon2id profile and consumes recovery authority. Replay, wrong token, expiry, state and malformed password return one generic authentication failure.

### Password change

Password change binds exact organization, account, normalized username, application subject, source digest and expected credential/lifecycle versions. It performs current-password verification against the real or dummy record, rejects reuse of the existing password, applies existing account/source throttles and installs a fresh salt/verifier atomically. No password-derived idempotency digest is stored. Browser C1C2 will use one-time form state so clients cannot safely replay secret bodies.

### Final-active-administrator protection

Disable and removal are deployment-operator commands in this slice. A serializable transaction locks all active local organization-administrator account/principal rows in deterministic account-ID order before changing a target. If the target is the final active administrator, the mutation conflicts. Concurrent attempts to disable two remaining administrators therefore have exactly one winner. Pending accounts are not disabled/removed through these commands; pending activation reissue remains the separate installer path.

The runtime role retains INSERT/SELECT-only principal mapping authority and receives column-level UPDATE only for `revocation_version`. Roles, subject and account mapping remain immutable.

## Consequences

- Exposed or unwanted accounts can be invalidated without deleting an organization.
- Terminal removal destroys the verifier while preserving safe identity/audit history.
- Recovery and password-change primitives are ready for strict browser composition but cannot yet be initiated through a supported user flow.
- Existing sessions close on state, credential-version or revocation-version mismatch.
- Operator CLI status supplies the expected lifecycle version required by disable/remove commands.
- MFA and production local-password use remain outside this evaluation profile.

## Rejected alternatives

- **Delete account/principal rows:** destroys audit and relationship history.
- **Allow disable/remove of the final active admin:** creates avoidable tenant lockout.
- **Reuse activation state for recovery:** conflates first activation with post-activation authority and replay semantics.
- **Store an encrypted recovery/password body:** creates unnecessary reversible credential custody.
- **Expose recovery before a completion route exists:** can lock out the account with no supported recovery path.
- **Grant broad UPDATE on principal mappings:** permits subject/role authority mutation outside governed administration.
- **Implement generic admin settings mutations:** bypasses domain capability, expected-version and audit boundaries.
