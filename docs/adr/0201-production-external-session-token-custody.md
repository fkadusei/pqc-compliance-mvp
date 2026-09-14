# ADR 0201: Production external session-token custody

- **Status:** Accepted; implementation built and locally exercised with production-class test material custody
- **Date:** 2026-09-14
- **Slice:** `PQC-043C2B4D3`

## Context

After OIDC or SAML authentication, the provider may return access and refresh tokens. ADR 0105 kept those bodies in a bounded evaluation-only memory adapter. PostgreSQL stored only a reference, but production had no usable adapter and a crash between external storage and session creation could orphan token material without a durable reconciliation record.

Placing token bodies or reversibly encrypted blobs in PostgreSQL would expand database, backup and operator exposure. Returning them to the browser would cross the confidential-BFF boundary. A production design must bind external storage to the exact organization, access plane, browser origin, provider and session, make usability dependent on the matching active session, survive process loss, support rotation/revocation, and close ambiguous cleanup without fallback.

## Decision

Add two replaceable boundaries:

1. `internal/sessioncustody/production` implements the existing `TokenCustody` contract and owns lifecycle orchestration.
2. One separately approved production-class `SessionTokenMaterialCustody` stores token bodies under an exact safe authority and opaque material reference.

The safe authority includes deployment scope, session digest, provider, token type, sorted unique scopes and token expiry. It contains no access, refresh or ID token body. PostgreSQL migration 084 stores that authority, the PQCScan custody reference, external material reference and lifecycle only under forced RLS. Additive migration 085 indexes bounded abandoned/cleanup/expiry reconciliation without changing 084.

Initial creation follows `AUTHORIZED → external Put → READY`. After the BFF commits exact session metadata, it must call `Bind`; PostgreSQL verifies the matching active session before `READY → BOUND`. Cookies are issued only after binding. Only `BOUND` records whose exact session is still active may validate or load token material. Provider identity, tenant, plane, origin, adapter and reference cannot be supplied by the browser or token response.

Revocation follows `BOUND/READY → CLEANUP_REQUIRED → external Delete/absent → CLOSED`. Logout and authority changes revoke session metadata before deletion. External outage fails closed without selecting managed-local, memory, file or another provider. Material absence/substitution becomes a closed invalid-material outcome; transient unavailability remains distinguishable so operations can correlate the custody outage while the BFF still denies and revokes the affected session.

`Rotate` prepares new custody for a caller-supplied fresh session key/CSRF record, performs the existing exact session-metadata rotation, binds the new custody, then retires the old material. Failure before metadata rotation deletes the new material. Failure to bind the new record revokes it and requires reauthentication; the old session is never restored. Failure to delete old material returns a safe cleanup-pending result while the new exact session remains usable and the old session remains revoked.

Bounded reconciliation processes cleanup-required records immediately, abandons AUTHORIZED/READY material that remains unbound for 30 seconds, closes BOUND material when its exact session is no longer active, and processes remaining BOUND records at token expiry. A crash after Bind but before cookie delivery therefore remains bounded by the session's idle lifetime. Concurrent workers may repeat only the exact same reason. All ledger and material calls have 1-30 second bounds. Application credentials cannot delete custody history or mutate immutable authority; every lifecycle transition requires a matching safe audit event.

## Stored and prohibited data

PostgreSQL may store organization, plane, origin, provider, session digest, token type, sorted scopes, expiry, opaque references, state and fixed closure codes. Audit contains only fixed plane/provider/state/closure metadata.

PostgreSQL, audit, logs, errors, UI and configuration have no fields for access, refresh or ID token bodies, cookies, authorization codes, SAML assertions, client secrets, passwords, private keys or provider error bodies. The external adapter is solely responsible for protected token serialization, encryption, key policy, backup exclusion, access logging and deletion.

## Crypto agility

The existing `browser-session-token-custody` use remains profile `session-token-custody-v1` and now maps to the production coordinator plus external material seam. A concrete adapter must register its exact encryption/integrity algorithm, key authority and migration plan before activation. Custody is deployment-selected, never tenant/provider/browser selected; unknown or evaluation adapters fail closed without fallback.

## Consequences and limitations

Cloud-free race tests and disposable PostgreSQL 17 prove store/bind/validate/load/revoke, exact active-session binding, process reconstruction, cross-tenant denial, concurrent binding/reconciliation, transient outage versus substitution behavior, fail-closed rotation, RLS, immutable authority, audit and secret-column absence. The production BFF proves bind-before-cookie and revoke/delete on bind failure.

No concrete Vault/KMS/HSM token-material adapter is approved or production qualified here. `PQC-043C2B4D4` must select and package approved D2 intent and D3 token adapters, supervise reconciliation, join the D1 listeners and qualify direct/authenticated-gateway deployment profiles. B4E retains live-provider logout/refresh, metadata/key rollover, HA/load/outage, backup/restore and independent approval.
