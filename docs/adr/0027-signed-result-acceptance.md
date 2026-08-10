# ADR 0027: Signed, lease-bound result acceptance

**Status:** Accepted
**Date:** 2026-08-10

## Context

A structurally valid `ScanResultEnvelope` does not prove who produced it, whether that runner currently owns the job, whether its software is compatible, or whether the result is a stale replay. Network authentication alone terminates at an API connection and does not provide a portable content binding across retries, gateways, connector queues, and audit storage. A signature alone also cannot prevent a correctly signed result from an expired or superseded lease from changing terminal state.

## Decision

Wrap result envelopes in strict `ResultSubmission` schema 1.0.0. Sign canonical claims containing schema version, lease ID and attempt, idempotency key, key ID, algorithm, UTC signature time, and SHA-256 envelope digest. The initial implementation uses Ed25519 and organization-scoped registered runner public keys. Workload identity or mTLS remains required for transport; private keys remain in a platform keystore/KMS and never enter jobs, reports, logs, or the control-plane database.

Accept a new result only when the immutable job/result bindings remain valid; the key belongs to the organization and leased runner and was valid and unrevoked; result schema, report schema, and runner version are allowlisted; the signed lease attempt is current and active; runner chronology fits the lease and job deadline; server receipt occurs inside the lease; and the job is `RUNNING`.

The server creates the receipt timestamp. An exact retry with the same idempotency key and signed-content digests returns the original receipt, including after terminal transition or lease expiry. Reusing that key for changed content fails, and a new key cannot reopen a terminal job. Persistence must atomically insert the unique tenant/job/idempotency receipt, immutable result, and terminal transition while guarding the current lease/job version.

Ed25519 provides current interoperable authentication but is not quantum resistant. Algorithm and key ID are explicit so an approved ML-DSA or hybrid signature profile can be introduced through compatibility policy and a versioned contract. Long-lived attestations should migrate before cryptographically relevant retention horizons require PQC authenticity.

## Consequences

Managed workers, outbound connectors, and CI runners share one fail-closed acceptance decision. Server receipt time, lease state, key registry, and compatibility policy remain authoritative rather than runner supplied. Exact delivery retries are safe, while signature, lease, and state checks provide complementary defenses.

The pure Go validator does not solve database races, key enrollment, workload identity issuance, revocation distribution, or API authorization. Those belong to the organization-scoped PostgreSQL control plane and identity adapters and must be implemented before remote ingestion is enabled.

## Alternatives considered

- **Trust mTLS alone:** authenticates a connection but does not bind queued/retried content to a lease and idempotency record.
- **Trust signatures alone:** accepts stale work from superseded leases and cannot enforce terminal-state ordering.
- **Use runner completion time as receipt:** permits backdating and weakens audit chronology.
- **Store a shared HMAC secret per worker:** complicates connector secret distribution and gives verifiers signing capability.
- **Require ML-DSA immediately:** desirable for the target state, but no approved project runtime/provider abstraction exists yet; the versioned algorithm field and compatibility gate preserve a governed migration path.
