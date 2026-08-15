# ADR 0050: Google Cloud KMS hybrid result-signing adapter

## Status

Accepted for the current unreleased development slice. Live provider qualification remains pending.

## Context

ADR 0048 defined provider-neutral custody and ADR 0049 proved it against AWS KMS. A second managed adapter tests portability without moving provider concepts into execution, policy, leasing, storage, or verification. The `ML-DSA-65+Ed25519-v1` profile requires pure Ed25519 and ML-DSA-65 with the non-empty `pqcscan-result-submission-v1` context; algorithm labels alone do not prove signature compatibility.

Google Cloud KMS currently exposes `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`, `EC_SIGN_ED25519`, raw checksummed public-key formats, exact asymmetric key-version signing, and software/HSM protection levels. Cloud KMS IAM is granted at the CryptoKey level rather than an individual version, so application pinning and key-level least privilege must work together.

Primary references: [Cloud KMS algorithms](https://docs.cloud.google.com/kms/docs/algorithms), [digital signatures](https://docs.cloud.google.com/kms/docs/digital-signatures), [asymmetricSign API](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign), [resource hierarchy](https://docs.cloud.google.com/kms/docs/resource-hierarchy), [permissions and roles](https://docs.cloud.google.com/kms/docs/reference/permissions-and-roles), and the [official Go client](https://pkg.go.dev/cloud.google.com/go/kms/apiv1).

## Decision

Add `internal/keyprovider/gcpkms` behind the existing `worker.ResultCustodyKey` contract and expose it only through the explicit `google_cloud_kms` worker setting.

- Require two fully qualified immutable CryptoKeyVersion names and distinct registered runner-key IDs. Versionless CryptoKeys and other mutable indirection are rejected.
- Require the parent purpose `ASYMMETRIC_SIGN`, a non-import-only parent, an enabled version, the exact algorithm and configured protection level, and no import/reimport metadata.
- Accept `SOFTWARE`, `HSM`, and `HSM_SINGLE_TENANT` in the adapter. Reject `EXTERNAL` and `EXTERNAL_VPC` until a separate external-key-manager custody and attestation review exists. The included qualification Terraform intentionally provisions only `SOFTWARE` or `HSM`.
- Request ML-DSA public bytes as `NIST_PQC` and Ed25519 as `DER`. Require the returned version name, algorithm, protection level, format, and CRC32C before validating the public bytes against the runner-key contract.
- Move FIPS 204 external-mu computation into a small provider-neutral package shared with AWS. Send the 64-byte representative through the Google `data` field for `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`; send exact canonical claims for pure Ed25519.
- Attach CRC32C to every sign request. Require provider confirmation that it verified the data checksum, and require the exact key version, protection level, exact signature size, and a valid signature CRC32C in every response.
- Continue to verify both signatures locally through `CustodyHybridSigner` before durable persistence or upload.
- Load credentials only through Application Default Credentials. The worker JSON contains public resource names and protection expectations, never access tokens, service-account keys, or private signing material. There is no fallback to development-file or another provider.
- Close the Google KMS SDK client during normal worker shutdown and startup failure unwinding.

## Consequences

- PQCScan now has two independently isolated managed custody adapters that preserve the same core signature profile.
- Normal tests use a local fake of four KMS methods. They run without Google Cloud, while an explicit build-tagged live test fails on missing configuration rather than skipping.
- The qualification module creates two signing-only keys, prevents Terraform destruction, and grants a four-permission custom role to one existing worker service account on those keys. Production still requires workload identity, protected remote Terraform state, audit correlation, negative testing, quota/latency/residency review, rotation and revocation operations, and an authorized live pass.
- Google Cloud IAM cannot be bound directly to one key version. A principal authorized on a CryptoKey could technically use another version through raw provider APIs, but PQCScan's adapter will initialize and sign only with the configured exact version and reject a different version in responses. Operational IAM and audit policy must still prohibit unreviewed clients.
- This does not provide GitHub App RSA custody, TLS key custody, an issuer, or an on-premises adapter.

## Rejected alternatives

- **Use a versionless key name:** asymmetric signing requires a version and movable selection would break runner-key registration.
- **Use pure ML-DSA and discard the existing context:** changes the signed profile and weakens domain separation.
- **Trust transport security without CRC32C:** discards provider-supported end-to-end corruption detection.
- **Store a service-account JSON key with the worker:** creates a long-lived exportable credential outside the workload-identity boundary.
- **Grant Cloud KMS Admin or project-wide signing authority:** violates least privilege and separation of duties.
- **Treat a passing fake test as cloud qualification:** cannot prove account policy, regional availability, provider behavior, quota, latency, or audit operations.
