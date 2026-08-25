# ADR 0093: Secret-free worker credential revocation ledger and broker-owned cleanup

## Status

Accepted as built, locally qualified against disposable PostgreSQL, and exercised through the exact KMS/GitHub worker gate with secret-free lifecycle verification. ADR 0094 provides collector-path parity. ADR 0095 keeps secret-free quarantine as the built/default profile and reserves encrypted recovery as a future unselectable profile.

## Context

ADR 0092 requires immediate cleanup of every GitHub installation token used for worker acquisition, but a simultaneous worker/broker failure can lose the only token before cleanup. A token digest cannot authenticate GitHub's revocation endpoint. Persisting the token in PostgreSQL, a result outbox, audit, or worker storage would create an unapproved secret-custody boundary.

The earlier worker-owned DELETE also let the untrusted scanning process claim cleanup. A compromised worker could retain or substitute a token unless the isolated broker independently bound and executed revocation.

## Decision

Migration 024 adds `repository_credential_revocation_events`, an append-only forced-RLS lifecycle ledger with INSERT/SELECT-only runtime grants. It stores only organization, broker, provider, integration, repository, runner, job, lease, attempt, commit, algorithm-labelled SHA3-384 credential fingerprint, authoritative times, and a closed event type. It has no field for bearer tokens, provider bodies, private keys, acquisition capabilities, or raw errors.

The lifecycle is:

1. Control-plane authorization appends `AUTHORIZED` before provider issuance and returns a non-secret credential ID. Its conservative quarantine lasts 65 minutes.
2. The broker appends `ISSUED` with a one-way fingerprint and actual provider expiry before delivering the token. Ambiguous provider failures remain quarantined. `NOT_ISSUED` is allowed only when no provider creation was attempted, such as a missing governed mapping.
3. Before provider revocation, the broker asks the control plane to constant-time match the credential ID, broker identity, current `ISSUED` state, and fingerprint. A substituted token is denied before provider egress.
4. The broker performs the fixed GitHub cleanup with bounded retries and closed 204/401/403 success, clears its matching memory cache, then appends `CLEANUP_CONFIRMED`.
5. Any unresolved `AUTHORIZED` or `ISSUED` record blocks a different job/lease/attempt for the same tenant/provider/integration/repository until confirmed cleanup or provider expiry. The exact active authority may hold at most four unresolved records so bounded refresh/retry remains possible.

Every transition is server-time, tenant-scoped, immutable, audited, idempotent where safe, and closed on changed replay. Cleanup-confirmation failure after successful provider revocation remains quarantined until a retry proves the provider is already closed or the recorded expiry passes.

`provider-credential-fingerprint` is a separately registered crypto-agility use case. SHA3-384 is a correlation profile only. It grants no credential, provider, posture, tenant, or revocation authority and has a versioned successor migration plan.

## Consequences

- A worker/broker crash leaves visible conservative uncertainty instead of a false cleanup claim.
- New leases for the affected repository are quarantined without blocking unrelated repositories.
- Token substitution is rejected before GitHub receives the cleanup request.
- PostgreSQL, audit, logs, reports, outboxes, and source workspaces remain credential-free.
- Expiry releases quarantine without claiming that PQCScan actively revoked the credential.
- This slice covers the scan-worker credential path and its exact evaluation provider profile. ADR 0094 applies the equivalent secret-free lifecycle to collector credentials without merging their distinct authority schemas or persistence tables.
- The ledger cannot actively revoke a token after all token-bearing processes lose memory.

## Encrypted-custody decision

No encrypted token persistence is added. ADR 0095 accepts secret-free quarantine as the built/default profile and reserves encrypted recovery as an unselectable future profile. Any implementation still requires non-exportable envelope protection, exact tenant/run binding, read/revoke-only authority, strict TTL, HA, immutable audit, automatic destruction, replay closure, incident approval and recovery qualification. It cannot weaken this secret-free path or introduce fallback.

## Rejected alternatives

- Store plaintext or merely base64-encoded tokens in PostgreSQL or the worker outbox.
- Treat a digest as sufficient provider revocation authority.
- Trust a worker-supplied “revoked” flag without broker execution.
- Send an unverified worker token to the provider before ledger fingerprint authorization.
- Clear uncertainty on malformed or ambiguous provider responses.
- Block all tenants or repositories when only one governed repository authority is uncertain.
