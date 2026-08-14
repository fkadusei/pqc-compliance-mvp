# ADR 0030: Hybrid PQC signatures for remote scan results

**Status:** Accepted
**Date:** 2026-08-13

## Context

The v1.0 result-submission contract authenticates a lease-bound envelope with Ed25519. That protects current control-plane integrity but is not quantum resistant, which conflicts with the product's long-lived evidence goals and its own migration guidance. Replacing Ed25519 immediately with one new algorithm would remove classical implementation diversity during the transition.

## Decision

Adopt the versioned profile `ML-DSA-65+Ed25519-v1`. Both component signatures are required over identical canonical claims containing the schema/profile, lease ID and attempt, idempotency key, UTC signing time, envelope digest, and the ordered signer descriptors. ML-DSA-65 is first and uses the domain-separation context `pqcscan-result-submission-v1`; Ed25519 is second. Key IDs must be distinct. Removing, reordering, substituting, or invalidating either component fails verification.

Use NIST FIPS 204 ML-DSA-65 through pinned Cloudflare CIRCL v1.6.3 while the project remains on Go 1.25. Keep the provider isolated in `internal/execution` so a stable Go standard-library or validated customer cryptographic module can replace it without changing the wire profile. Private keys remain runner-local in an approved keystore, KMS, Vault, or HSM adapter; only public verification keys enter the control plane.

Introduce schema 1.1.0 additively. The existing v1.0 Ed25519 HTTP/PostgreSQL path remains available only during the controlled multi-key migration and must never be represented as PQC protected. Production policy will require the hybrid profile after runner-key registration, receipts, storage constraints, and atomic acceptance support both keys.

The first integration slice implements algorithm-bound Ed25519 and ML-DSA-65 public-key registration, immutable key IDs, rotation by addition, and idempotent actor-audited revocation. PostgreSQL independently enforces the 32-byte and 1,952-byte public-key encodings. Leasing intentionally continues to require any active key until the versioned hybrid upload and atomic acceptance path can require both algorithms without breaking transitional runners.

Apply the same crypto-agile profile later to signed CryptoDB/policy bundles, release manifests, and attestations. SLH-DSA remains a candidate for infrequent offline-root signatures, not routine scan-result traffic. ML-KEM is a key-establishment algorithm and is not used for signatures.

## Consequences

Signatures and public keys are larger, and every result incurs two signing and verification operations. The contract gains algorithm agility and transition safety: a quantum adversary must still defeat ML-DSA-65, while a catastrophic ML-DSA implementation failure does not automatically remove the classical check. Application-level canonical claims prevent a component signature from being silently detached or relabeled.

This ADR does not make transport authentication optional. OIDC for users, workload identity or mTLS for runners, lease/state validation, replay protection, and atomic persistence remain independent required controls.

## Alternatives considered

- **ML-DSA-65 only:** quantum resistant but removes transition diversity and compatibility.
- **Ed25519 only:** interoperable but not quantum resistant.
- **ML-DSA-87 for every result:** stronger parameter set with unnecessary size/cost for this workload.
- **SLH-DSA for every result:** valuable algorithmic diversity but substantially larger/slower for routine submissions.
- **Wait for all ecosystem standards:** leaves long-lived evidence on a known non-PQC authentication path and delays the provider-independent contract work.
