# ADR 0200: Production authentication-intent custody

- **Status:** Accepted; implementation built and locally exercised with production-class test custody
- **Date:** 2026-09-13
- **Slice:** `PQC-043C2B4D2`

## Context

OIDC and SAML browser authentication require short-lived state, browser binding, nonce and PKCE material across a redirect. The existing evaluation adapter kept the complete intent in one process. A restart or a callback reaching another replica therefore failed, and production selection was deliberately closed.

Persisting the complete intent in PostgreSQL would put reusable nonce and PKCE-verifier bodies into the primary metadata database, conflict with ADR 0105, and expand backup, database-administrator and incident exposure. Treating a digest as recoverable material would be incorrect. A production design must survive process loss, consume once across replicas, preserve tenant and access-plane authority, and make ambiguous partial storage recoverable without permitting replay.

## Decision

Split production authentication intent into two replaceable boundaries:

1. PostgreSQL stores only immutable organization, access plane, exact browser origin, provider, request/callback/return identifiers, purpose-labelled state/nonce/login-binding digests, PKCE S256 challenge, opaque custody reference, bounded timestamps and a closed lifecycle.
2. One separately approved production-class `AuthenticationIntentMaterialCustody` stores only the nonce and PKCE verifier under the exact safe authority and opaque reference. It must support exact put, atomic take and idempotent delete without fallback.

`internal/authintent/production` coordinates `AUTHORIZED → READY → CLAIMED → CLOSED`. PostgreSQL authorization commits before custody write. A failed or ambiguous write becomes `CLEANUP_REQUIRED`; it never becomes callback authority. Callback processing atomically claims `READY` metadata before custody releases material, so concurrent replicas have one winner. The returned callback state reconstructs the state body; state itself is never stored in custody. Material mismatch, wrong browser binding, expiry, cross-tenant/plane/origin/provider use, replay, cancellation or dependency uncertainty fails closed.

Every ledger/custody operation is bounded to 1-30 seconds. Bounded reconciliation processes expired `AUTHORIZED`, `READY`, `CLAIMED` or `CLEANUP_REQUIRED` rows. It preserves the original failure classification, verifies custody deletion or absence, then closes the row. Concurrent reconcilers may repeat only the exact same cleanup/closure reason; a different terminal reason conflicts. Application code cannot delete history. Controlled organization deletion is database-administrator-only and requires external-custody reconciliation first.

Production BFF construction now binds a scoped intent store to the exact organization, `USER` or `ADMINISTRATION` plane, HTTPS origin and provider. Governance output must resolve to the same configured organization before session custody can run.

## Stored and prohibited data

PostgreSQL and audit may contain only the safe metadata listed above. They have no fields for authorization codes, SAML responses/assertions, nonce bodies, PKCE verifiers, access/refresh/ID tokens, passwords, client secrets, private keys or provider error bodies. Audit records contain fixed lifecycle state, plane, provider and closed reason only.

The custody interface receives nonce and PKCE verifier bodies. Implementations must keep their serialization, encryption, key management, access logging, backup and deletion inside the approved custody boundary. No concrete Vault/KMS/HSM adapter is approved by this ADR.

## Crypto agility

The new deployment use is registered as `browser-authentication-intent-custody` profile `auth-intent-custody-v1`. Its algorithm is an approved, explicitly versioned external secret-custody profile selected by deployment, never by tenant, browser or provider input. PKCE remains the existing `pkce-s256-v1` provider-protocol profile; purpose-labelled correlation remains `opaque-random-sha3-384-v1`. Unknown custody profiles and evaluation adapters fail closed without fallback.

## Consequences and limitations

The metadata path is built, cloud-free tested and exercised against disposable PostgreSQL 17 with a production-class in-process test custody. It proves restart reconstruction, RLS isolation, exact browser binding, one concurrent winner, immutable authority, audit coupling, expiry cleanup and secret-column absence.

This is not production-qualified custody. `PQC-043C2B4D3` must add external token/session custody. `PQC-043C2B4D4` must package an approved concrete intent custody, its reconciliation supervisor and D1 listeners into exact direct/gateway deployment profiles. B4E retains live provider, HA, load, outage, rotation, revocation, backup/restore and independent evidence.
