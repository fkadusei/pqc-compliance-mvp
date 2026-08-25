# ADR 0094: Secret-free collector credential revocation ledger and broker-owned cleanup

## Status

Accepted as built, locally qualified against cloud-free tests and disposable PostgreSQL, and exercised through the exact KMS/GitHub collector gate with secret-free lifecycle verification. ADR 0095 keeps secret-free quarantine as the built/default profile and reserves encrypted recovery as a future unselectable profile.

## Context

ADR 0091 made immediate GitHub token cleanup part of successful collector coverage, but the collector performed the provider DELETE itself. A collector or broker crash could therefore lose the only token before cleanup without durable uncertainty, and a compromised collector remained the process claiming provider revocation. ADR 0093 closed these gaps for scan-worker credentials without storing bearer tokens. Collector credentials require the same lifecycle while preserving five-minute server-selected run authority, distinct collector identity, read-only source resolution, and secret-free evidence.

## Decision

Migration 025 adds `collector_credential_revocation_events`, a separate append-only forced-RLS lifecycle ledger with INSERT/SELECT-only runtime grants. It stores organization, non-secret credential ID, broker, provider, collector, run, integration, scope, asset, repository, ref, algorithm-labelled SHA3-384 fingerprint, authoritative times, and a closed event type. It has no field for bearer tokens, provider bodies, private keys, acquisition capabilities, raw errors, or local paths.

The collector lifecycle is:

1. The authenticated collector broker presents exact server-selected run authority. The control plane locks the tenant/integration/repository scope, verifies the active run, appends `AUTHORIZED` before provider issuance, and returns a non-secret credential ID plus conservative 65-minute quarantine.
2. The broker appends `ISSUED` with a one-way fingerprint and provider expiry before delivering the memory-only token. Proven non-issuance may append `NOT_ISSUED`; ambiguous provider outcomes remain quarantined.
3. The collector uses the token for one exact governed ref read, then returns credential ID plus token only to the authenticated collector broker. It cannot select a provider cleanup endpoint.
4. The broker asks the control plane to constant-time match organization, broker, collector, credential ID, current lifecycle state, and fingerprint before any provider cleanup egress. A substituted token or collector is denied.
5. The broker performs the fixed GitHub cleanup with bounded provider behavior and appends `CLEANUP_CONFIRMED`. The collector retries the local cleanup exchange at most twice under a cancellation-independent timeout and refuses observation acceptance when cleanup is uncertain.
6. Unresolved `AUTHORIZED` or `ISSUED` state blocks a different collector run for the same tenant/provider/integration/repository until confirmation or recorded provider expiry. One active run may hold at most four unresolved records for bounded issuance retry.

Every transition uses server time, tenant-scoped authority, immutable rows, strict schemas, closed replay, and secret-free audit. The existing `provider-credential-fingerprint` crypto-agility profile remains correlation-only and grants no tenant, provider, cleanup, scan, policy, or posture authority.

## Consequences

- Normal collector cleanup is executed by the isolated broker, not trusted to the collector process.
- Collector or broker failure leaves visible conservative uncertainty and quarantines conflicting runs rather than creating a false cleanup claim.
- Substituted tokens and collector identities are denied before provider egress.
- PostgreSQL, audit, reports, observations, logs, and source workspaces remain free of provider credentials.
- Provider expiry releases quarantine without claiming PQCScan actively revoked the token.
- The collector refuses observation acceptance and COMPLETE coverage unless the broker confirms cleanup.
- The ledger cannot actively revoke after every token-bearing process loses memory.

## Encrypted-custody decision

No encrypted token persistence is added. ADR 0095 accepts quarantine-until-expiry as the built/default profile and reserves encrypted broker custody/reconciliation as an unselectable future profile. Such an implementation must use non-exportable envelope protection, exact tenant/run binding, read/revoke-only authority, strict TTL, HA, immutable audit, automatic destruction, replay closure, incident approval and provider qualification. It cannot weaken or silently replace the secret-free path.

## Rejected alternatives

- Persist plaintext, base64, reversibly encoded, or token-bearing collector data in PostgreSQL, audit, observations, or reports.
- Treat a fingerprint as provider revocation authority.
- Continue trusting collector-owned provider DELETE as proof of cleanup.
- Allow provider events, repository content, or request bodies to select tenant, collector, scope, or cleanup endpoint.
- Clear uncertainty after malformed, ambiguous, or unconfirmed provider behavior.
- Block unrelated repositories or tenants because one exact repository authority is uncertain.
