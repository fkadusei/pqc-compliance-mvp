# ADR 0031: Lease-bound hybrid result acceptance

**Status:** Accepted
**Date:** 2026-08-14

## Context

ADR 0030 selected the all-of `ML-DSA-65+Ed25519-v1` result profile. Registration of both public-key algorithms alone is insufficient: a server that selects arbitrary active keys could choose keys whose private halves are unavailable to a runner, while accepting signer IDs only at upload time would allow key substitution after leasing. A compatibility path must also avoid letting a new runner downgrade a hybrid lease to the legacy Ed25519-only submission.

## Decision

The authenticated runner requests a lease with one exact ordered signer pair: ML-DSA-65 first and Ed25519 second. The runner is authoritative only about which private keys it controls; the control plane remains authoritative about tenant/runner ownership, algorithm, validity, revocation, job eligibility, lease time, and attempt. Both IDs must be distinct.

PostgreSQL stores the signature profile and both key IDs on the lease. Generated constant algorithm columns and composite foreign keys bind each ID to the required algorithm independently of application validation. Results and receipts repeat the same profile/key binding. Legacy rows are backfilled as `Ed25519-v1`; new leasing accepts only the hybrid profile.

`POST /v1/runner/results/hybrid` parses schema 1.1.0 and rejects authenticated tenant or runner mismatch before storage. Inside one serializable transaction, the repository locks the job and lease, loads the exact two public keys and any receipt, invokes deterministic all-of verification, and for a new acceptance stores the complete submission, envelope/report, receipt, lease closure, terminal job transition, and audit event. The legacy endpoint cannot accept a hybrid lease.

Idempotency is defined over the complete normalized signed submission, not only its claims. ML-DSA signing is randomized, so a runner must retain and retry the exact signed object when delivery outcome is unknown. Re-signing identical claims produces different content and is rejected under the same idempotency key. An exact retry returns the original receipt even after terminal transition or later key revocation, provided the original acceptance preceded revocation.

## Consequences

The design prevents profile downgrade, signer removal/reordering/substitution, and race-separated partial acceptance. Runners must manage an active pair and retain the serialized signed object until its receipt is confirmed. Key rotation occurs by registering a new public key, requesting later leases with the desired pair, and revoking retired keys after outstanding leases are resolved.

The legacy route remains temporarily necessary for pre-migration leases but is not reachable through new lease issuance. Removing it later requires an operator-confirmed drain or expiry of every legacy lease and a separate contract-removal decision.

## Alternatives considered

- **Server selects any active pair:** the server cannot know which private keys are available to a particular runner instance.
- **Runner selects signers only during upload:** this weakens the lease into a non-authoritative signer hint and enables post-lease substitution.
- **Accept either component during migration:** this is a downgrade path and falsely labels classical-only acceptance as hybrid protection.
- **Idempotency over claims only:** randomized re-signing could hide changes to the accepted evidence object and complicate durable receipt auditing.
