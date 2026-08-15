# ADR 0049: AWS KMS as the first managed hybrid result-signing adapter

## Status

Accepted for the current unreleased development slice.

## Context

ADR 0048 established a provider-neutral, locally verifiable custody boundary but deliberately enabled no production provider. The `ML-DSA-65+Ed25519-v1` result profile signs the same bounded canonical claims with pure Ed25519 and ML-DSA-65 using the non-empty context `pqcscan-result-submission-v1`. A provider must preserve those exact semantics; supporting an algorithm name alone is insufficient.

Current official provider capabilities were reviewed before implementation:

| Provider | Relevant capability | Decision for this slice |
|---|---|---|
| AWS KMS | `ML_DSA_65`, `ECC_NIST_EDWARDS25519`, raw Ed25519, and ML-DSA `EXTERNAL_MU`; AWS states ML-DSA key operations are protected by FIPS 140-3 Security Level 3 validated HSMs | Implement first managed adapter |
| Google Cloud KMS | Pure and external-mu ML-DSA-65 plus Ed25519, with software and HSM protection levels | Viable next managed adapter; not coupled into this slice |
| Vault Enterprise Transit | ML-DSA-65 and Ed25519 signing, but the documented `signature_context` parameter is specific to Ed25519ctx/Ed25519ph and no documented ML-DSA external-mu input was found | Keep as portable candidate pending a passing semantic proof |
| PKCS #11 | PQC mechanisms are emerging in the 3.2 Committee Specification Draft and actual device support varies | Do not treat the draft interface as proof of deployable ML-DSA custody |

Primary references: [AWS ML-DSA](https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html), [AWS offline ML-DSA operations](https://docs.aws.amazon.com/kms/latest/developerguide/offline-operations.html), [AWS Sign API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html), [Google Cloud KMS algorithms](https://docs.cloud.google.com/kms/docs/algorithms), [Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit), and [PKCS #11 3.2 CSD01](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/csd01/pkcs11-spec-v3.2-csd01.pdf).

## Decision

Add an AWS KMS adapter behind the existing `worker.ResultCustodyKey` interface and expose it through the worker's explicit `aws_kms` signing configuration.

- Require two immutable KMS key ARNs: one `ML_DSA_65` key and one `ECC_NIST_EDWARDS25519` key. Alias names are rejected because aliases can be retargeted independently of runner-key registration.
- During startup, call `DescribeKey` and `GetPublicKey`, then require an enabled customer-managed `AWS_KMS`-origin `SIGN_VERIFY` key, the exact key spec and signing algorithm, the configured ARN in each response, and an algorithm-matching SPKI object identifier.
- Convert the ML-DSA canonical message and context into the 64-byte FIPS 204 representative μ and call KMS with `ML_DSA_SHAKE_256` and `EXTERNAL_MU`. This preserves the existing non-empty domain-separation context and works independently of message size without changing the signature profile.
- Call KMS for Ed25519 with `ED25519_SHA_512` and `RAW`. Reject messages over the KMS 4096-byte raw limit rather than silently changing to Ed25519ph. The current digest-bearing canonical claims are deliberately bounded below that limit.
- Require bounded initialization and per-operation timeouts. Validate the returned key ARN, algorithm, signature size, and then rely on `CustodyHybridSigner` to verify both signatures locally before persistence or upload.
- Load AWS credentials only through the standard SDK credential chain. The worker JSON contains region and public key handles, never access keys or private material. Production deployments should use workload identity/IAM roles with `kms:DescribeKey`, `kms:GetPublicKey`, and `kms:Sign` restricted to the two exact key ARNs.
- Keep development-file signing available only under its explicit `development_file` adapter. No automatic fallback from AWS KMS is permitted.

## Consequences

- PQCScan has a concrete managed result-signing path that preserves the already-deployed hybrid verification contract and keeps both private keys outside the worker.
- Startup fails before leasing work when a key is disabled, imported, aliased, has the wrong algorithm/usage, or returns substituted public metadata.
- Normal unit and conformance tests use an in-process fake of the three-operation KMS surface; developers do not need AWS credentials or incur cloud calls. A separately authorized live integration test and deployment review are still required before production use.
- This adapter covers worker result signatures only. GitHub App RSA custody, workload TLS custody, certificate issuance, CloudTrail correlation, automated rotation/revocation telemetry, multi-region failover, quotas, cost controls, and a portable on-premises adapter remain separate work.
- AWS support does not become a core dependency: provider-specific code is isolated under `internal/keyprovider/awskms`, while policy, scan results, leasing, acceptance, and verification remain provider-neutral.

## Rejected alternatives

- **Drop the ML-DSA context to use a raw provider call:** changes the signed profile and weakens explicit domain separation.
- **Use Ed25519ph for large claims:** is not signature-compatible with pure Ed25519 and would require a separately versioned profile and migration.
- **Accept KMS aliases:** permits a key substitution without changing the registered runner key ID.
- **Trust the KMS response without local verification:** would allow wrong-key selection, corruption, or algorithm confusion to enter the durable outbox.
- **Implement every provider at once:** expands privileged code and operational assumptions before each provider has passed the same semantic and threat-boundary review.
