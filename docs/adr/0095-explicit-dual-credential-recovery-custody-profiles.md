# ADR 0095: Explicit dual credential-recovery custody profiles

## Status

Accepted as an architecture and compatibility decision. `secret_free_expiry_quarantine_v1` describes the built, locally qualified, exact-evaluation worker and collector behavior. `encrypted_revocation_custody_v1` is a reserved future profile and is not selectable, implemented, locally qualified, or production qualified. This ADR adds no provider-token persistence, encryption implementation, runtime configuration, API field, schema migration, or fallback.

## Context

ADRs 0093 and 0094 keep GitHub installation tokens memory-only while append-only secret-free ledgers retain safe issuance uncertainty, broker-owned cleanup confirmation, repository quarantine and provider expiry. If every token-bearing process loses memory after issuance but before cleanup, a fingerprint cannot authenticate the GitHub revocation endpoint. The system therefore blocks conflicting work until confirmed cleanup or expiry rather than falsely claiming revocation.

Defense, financial and other regulated organizations may reach different defensible conclusions. Some prohibit recoverable credential persistence and prefer the smallest possible secret surface. Others require an active revocation objective after process or node loss and can operate approved KMS, HSM or Vault custody. Treating one choice as universal would either force secret persistence on organizations that forbid it or make an active-revocation promise PQCScan cannot satisfy.

The current broker-owned issuance and cleanup boundary is the correct future extension seam. The scanner, collector, policy engine, report, observation and result-signing paths do not need secret-recovery authority.

## Decision

PQCScan will support two product-level profiles, but exactly one immutable profile applies to each credential issuance:

- `secret_free_expiry_quarantine_v1` is the default and the only currently implemented profile. Provider tokens remain memory-only. Total token-bearing process loss produces conservative quarantine until confirmed cleanup or recorded provider expiry.
- `encrypted_revocation_custody_v1` is a reserved future high-assurance profile. It may become selectable only after a separate implementation ADR, versioned contracts and migrations, a concrete provider-neutral adapter, cryptographic-use registration, adversarial tests, operations documentation and exact platform qualification are complete.

There is no blended issuance state and no automatic fallback. If encrypted custody is eventually selected but unavailable, unhealthy, unqualified, unable to seal before delivery, unable to bind exact authority, or unable to produce a verified custody receipt, credential issuance fails closed. It must never continue under the secret-free profile without a new authenticated governance decision.

### Authority and selection

The control plane will eventually derive the profile from authenticated organization governance constrained by the deployment's approved capability allowlist. A target, repository, provider event, worker, collector, browser, broker request body or AI component cannot choose or weaken it. Dedicated and on-premises deployments may pin one allowed profile; multi-tenant hosted deployments may offer an organization choice only when the platform has qualified that exact adapter.

The profile will be bound to the authorization grant and immutable credential lifecycle record before provider issuance. Profile changes apply only to future credentials. Existing credentials finish under the profile selected at authorization. Downgrade, rollback, ambiguous legacy interpretation and changed-profile replay fail closed.

The current 1.0.0 lifecycle contracts remain unchanged while only secret-free behavior exists. The future encrypted implementation must introduce an explicit contract version and checksummed migration that backfills historical rows as `secret_free_expiry_quarantine_v1`, preserves unresolved legacy cleanup, and never infers encrypted custody from missing state.

### Shared lifecycle and separate custody

Both profiles retain the existing secret-free AUTHORIZED, ISSUED, NOT_ISSUED and CLEANUP_CONFIRMED ledgers, fingerprint authorization, exact tenant/repository/lease-or-run binding, four-record ceiling, quarantine and expiry semantics. The ordinary ledger, audit, reports, observations, result outbox and source workspace remain free of tokens and ciphertext.

The future encrypted profile adds a logically separate custody store and authority boundary. It may be a dedicated service or separately authorized store appropriate to the deployment, but it cannot reuse ordinary ledger columns or application database access. Only the isolated broker or a separately authenticated revocation reconciler may invoke its narrow operations:

1. seal one token after provider issuance and before delivery, bound to exact organization, provider, integration, repository, credential ID, lease/run authority, profile version and provider expiry;
2. recover that exact token only for fixed-endpoint revocation;
3. destroy the custody record after confirmed provider cleanup or governed expiry processing; and
4. report only closed, token-free status and opaque correlation metadata.

No generic decrypt, export, list-all-token, arbitrary-provider request, scan, report or posture interface is permitted. Ciphertext, wrapped keys and custody receipts are restricted secret-system data and do not enter normal audit or evidence. Plaintext is bounded to broker/reconciler memory, explicitly cleared where practical, never logged, and never returned to the control plane.

### Cryptography and provider neutrality

The encrypted profile requires a distinct encryption key and must not reuse GitHub App signing, result signing, TLS, webhook HMAC or workload-identity keys. The implementation must register its cryptographic use in `internal/cryptoagility` with an algorithm-labelled versioned profile, replacement boundary, dual-read/rewrap migration, downgrade closure and retirement plan. AWS KMS, Azure Key Vault/Managed HSM, Google Cloud KMS, Vault Transit and on-premises HSM adapters must implement the same narrow contract without becoming product authority.

An adapter configured for one provider cannot fall back to another provider or to a development/file adapter. Keys, algorithms and provider handles come from authenticated deployment governance, never tenant target content. Backup retention, ciphertext deletion, crypto-erasure claims and key destruction must be qualified for each deployment rather than assumed.

### Failure truth

Encrypted custody reduces but cannot mathematically eliminate the provider-issuance crash window. A process can fail after the provider creates a token but before PQCScan durably seals it. That state remains AUTHORIZED or uncertain and follows secret-free quarantine-to-expiry behavior; the platform cannot claim active recovery for a token it never retained.

After a verified durable seal, broker response loss, worker/collector loss or broker restart may be reconciled through exact-authority recovery and provider revocation. Decrypt failure, custody outage, changed receipt, wrong tenant/profile/key, revocation ambiguity or destruction failure remains closed, quarantined and operator-visible. Provider revocation confirmation and ciphertext destruction are separate facts; neither can be inferred from the other.

## Consequences

- The current secret-free system remains unchanged and continues as the default.
- Organizations can later choose stronger active crash recovery without redesigning scanners, policy, findings, reports, observations or signed results.
- Each credential has one auditable custody truth rather than a blended or fallback state.
- Encrypted custody introduces a high-value secret store, decrypt/revocation authority, cryptographic lifecycle and larger provider/platform qualification matrix.
- Secret-free deployments retain lower infrastructure, compliance and operational burden but accept bounded provider-valid exposure and repository quarantine after total process loss.
- Exact defense or financial requirements determine whether the future profile is permitted or required; industry name alone does not select it.

## Future implementation acceptance gates

Before `encrypted_revocation_custody_v1` becomes selectable, the implementation must prove:

- authenticated tenant/deployment selection, immutable per-credential binding and changed-profile replay denial;
- no fallback, including adapter outage, wrong key/algorithm/provider, malformed ciphertext and partial rollout;
- seal-before-delivery, exact-authority recover-for-revocation and destroy-after-confirmation behavior;
- cross-tenant, broker, worker, collector, lease/run, repository, key and receipt substitution denial;
- strict TTL, bounded concurrency, rate limits, HA, restart, backup/restore, upgrade and disaster recovery;
- key rotation, rewrap or dual-read migration, algorithm replacement, revocation and crypto-erasure evidence;
- ciphertext, plaintext-token and private-key canaries across PostgreSQL, audit, logs, reports, observations, outboxes and support output;
- fixed provider egress, throttling, outage, ambiguous response and reconciliation behavior;
- separate SaaS, dedicated, on-premises and air-gapped applicability statements; and
- independent security and custody approval for each production profile.

## Rejected alternatives

- Make encrypted storage mandatory for every organization.
- Keep secret-free operation as an undocumented fallback from encrypted mode.
- Let a worker, collector, repository, provider event, UI or AI choose custody.
- Add unused token/ciphertext columns or an unimplemented selectable mode now.
- Reuse the ordinary credential ledger, result outbox or audit store for ciphertext.
- Reuse App-signing, result-signing, TLS or webhook keys for token encryption.
- Claim encrypted custody guarantees recovery across the pre-seal provider-issuance crash window.
