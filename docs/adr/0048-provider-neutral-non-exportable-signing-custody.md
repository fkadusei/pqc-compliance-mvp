# ADR 0048: Provider-neutral non-exportable signing-custody boundary

## Status

Accepted for the current unreleased development slice.

## Context

PQCScan has three distinct private-key uses: hybrid worker-result signatures, GitHub App RS256 authentication in the credential broker, and TLS workload authentication. Local evaluation uses private seed or PEM files. Production deployments may instead use cloud KMS, an enterprise HSM, Vault, a platform keystore, or an on-premises signing service. The core must not depend on one provider, but a generic remote-signing protocol would create a new privileged network service and algorithm-confusion surface before an approved provider has been selected.

The previous worker `HybridSigner` could construct the complete submission itself. Structural validation detected altered fields, but the worker did not have the provider public keys needed to verify the signatures before durable storage. The broker checked only the approximate RSA signature length before building a GitHub App JWT.

## Decision

Keep provider integration behind narrow, purpose-specific boundaries and make PQCScan own all canonical data:

- `execution.PrepareHybridResultSigning` creates an immutable signing plan containing the exact lease, attempt, idempotency key, timestamp, signer pair, and envelope digest. It returns defensive copies of the canonical message and ML-DSA domain-separation context.
- `worker.ResultCustodyKey` exposes only a public `CustodyKeyDescriptor` and one signing operation. The production constructor requires exact ML-DSA-65 and Ed25519 public-key encodings, distinct key IDs, a bounded provider identifier, and `PROVIDER_ASSERTED_NON_EXPORTABLE` protection.
- `worker.CustodyHybridSigner` pins both public keys at construction, sends only the canonical signing inputs to the adapters, verifies each returned component signature, assembles the submission through the immutable plan, and verifies the completed hybrid object again before it can enter the outbox. Provider errors are reduced to closed messages. An unverifiable provider response is terminal rather than retried indefinitely.
- `credentialbroker.AppDigestSigner` exposes its RSA public key in addition to RS256 digest signing. The JWT source validates and copies that key once, then requires an exact-size, cryptographically valid PKCS#1 v1.5 SHA-256 signature for every JWT.
- TLS certificate lifecycle continues to accept the standard Go `crypto.Signer` contract. Its existing certificate/public-key match check and a new opaque-signer conformance test demonstrate that lifecycle refresh does not require exportable private bytes.

`PROVIDER_ASSERTED_NON_EXPORTABLE` is deliberately named as an assertion. It is not hardware attestation and cannot prove that a buggy or malicious adapter has no private-key export path. Production approval must verify the selected provider, key policy, process permissions, audit trail, rotation, revocation, and deployment configuration. Development file adapters remain explicit and are not silently upgraded to production status.

## Consequences

- Provider adapters cannot choose or rewrite result claims; they receive a closed cryptographic primitive request.
- A wrong key, substituted algorithm, corrupted signature, or misconfigured provider fails before the signed result is persisted or transmitted.
- The worker, broker, and TLS lifecycle can integrate different custody products without changing policy or result schemas.
- Local conformance tests require no cloud account, HSM, production CA, or private network service.
- No production KMS/HSM/Vault adapter is enabled by this ADR. The worker and broker commands continue to accept only clearly named development file adapters until an organization-approved integration passes this contract and its operational review.
- Public verification keys and provider identifiers are configuration metadata; private keys, seeds, provider credentials, and raw provider errors remain prohibited from jobs, reports, outbox records, databases, and logs.

## Rejected alternatives

- **Let each adapter construct and sign its own submission:** permits canonicalization drift and gives the custody provider unnecessary control over authorized result fields.
- **Trust signature length or provider success:** does not detect wrong-key selection, algorithm substitution, corruption, or provider misconfiguration.
- **Invent a generic network signing API now:** creates authentication, replay, availability, request-authorization, and protocol-versioning obligations without a selected production trust boundary.
- **Tie core packages to one cloud KMS or HSM SDK:** breaks portable SaaS, BYOC, on-premises, and disconnected deployments.
- **Treat a non-exportable configuration flag as attestation:** creates false assurance; concrete adapter and deployment controls remain necessary.
