# Signing custody

## What is implemented

PQCScan now has provider-neutral, locally testable custody boundaries for all three production signing uses:

| Use | Core-owned input | Adapter contract | Verification before use |
|---|---|---|---|
| Worker result | Canonical lease-bound hybrid signing plan | `worker.ResultCustodyKey` for ML-DSA-65 and Ed25519 | Each component and the completed all-of submission |
| GitHub App authentication | SHA-256 digest of the exact RS256 JWT input | `credentialbroker.AppDigestSigner` | Exact pinned RSA public key and PKCS#1 v1.5 verification |
| Workload TLS | Certificate-bound TLS handshake input | standard Go `crypto.Signer` supplied by `transporttls.ConfigSource` | Certificate public key must match signer public key |

These interfaces ensure the scanner worker and credential broker do not need private-key export operations. They do not make the current file adapters production-ready and do not claim hardware attestation.

## Local verification

Run the focused cloud-free conformance suite:

```bash
make test-signing-custody
```

It verifies canonical-claim ownership, defensive copies, hybrid signature validity, algorithm and key substitution rejection, exportable-descriptor rejection, provider-error redaction, invalid-provider-response classification, broker-side RSA verification, and opaque TLS signer preservation. `make test-local` remains the full local release gate.

## Requirements for a production result-signing adapter

A concrete result adapter must provide two configured key handles:

- one ML-DSA-65 key and one Ed25519 key with distinct immutable key IDs;
- exact public verification bytes matching the registered runner keys;
- a bounded stable provider identifier;
- a `PROVIDER_ASSERTED_NON_EXPORTABLE` protection declaration;
- signing of only the request message and ML-DSA context supplied by PQCScan;
- context cancellation, strict timeouts, bounded responses, concurrency safety, and generic external errors.

The adapter must never return private key bytes or accept arbitrary algorithms, contexts, digests, key IDs, or claims from a scan job. PQCScan re-verifies every signature, but deployment approval must separately confirm provider key policies, operator access, audit retention, rotation, revocation, backups, high availability, and compromise response.

## Requirements for a production broker adapter

The broker adapter must expose the pinned RSA public key and sign only SHA-256 digests using RSASSA-PKCS1-v1_5 for GitHub App JWTs. It should bind the configured key handle to the expected GitHub App, reject other signing purposes, impose a short timeout, and emit provider audit events without JWTs, digests, signatures, tokens, or errors containing secrets. The broker verifies the returned signature before sending a JWT to GitHub.

### AWS KMS imported GitHub App adapter

Both broker executables now accept the closed `aws_kms_imported_rsa` adapter through shared `internal/appsigning` configuration. It permits only exact Region, immutable key ARN, GitHub's base64 SHA-256 DER-SPKI fingerprint, and a bounded timeout. Startup requires a customer-managed, enabled, single-Region, non-expiring `Origin: EXTERNAL` RSA signing key with RS256 support. Each operation sends one SHA-256 `DIGEST` with `RSASSA_PKCS1_V1_5_SHA_256`, binds returned ARN/algorithm/size, and verifies locally. AWS credentials come only from the workload SDK chain; configuration accepts no credential or development key field and never falls back.

GitHub generates App private keys and does not document arbitrary public-key registration, so this adapter cannot use an AWS-generated RSA key. A separate custodian must import the GitHub-generated key according to AWS's imported-material process. PQCScan never handles that body. AWS also requires durable external escrow for reimport, so this is runtime sign-only custody rather than proof that no exportable copy exists anywhere. The exact qualification profile now has an escrow-confirmed non-expiring import, matching GitHub/KMS public fingerprint, broker-role KMS signature, exact token lifecycle, and one governed ref/observation/dispatch path with immediate token revocation. Worker scan execution, crash-safe cleanup, rotation, reimport, workload deployment, restricted egress, recovery and production approval remain. See [AWS KMS App qualification](AWS_KMS_GITHUB_APP_QUALIFICATION.md), [deployment resources](../deploy/aws-kms-github-app/README.md), ADR 0090, and ADR 0091.

## Requirements for non-exportable TLS keys

A production `transporttls.ConfigSource` may obtain a certificate and an opaque `crypto.Signer` from an HSM, KMS bridge, SPIFFE workload API, Vault, or platform keystore. The signer public key must exactly match the leaf certificate. The complete certificate, signer, trust bundle, identity, expiry, and enrollment snapshot must pass the existing lifecycle checks before atomic publication.

## AWS KMS result-signing adapter

The worker now accepts the explicit `aws_kms` result-signing adapter shown in `config/worker.aws-kms.example.json`. It requires one immutable AWS KMS `ML_DSA_65` key ARN and one `ECC_NIST_EDWARDS25519` key ARN, validates their authoritative metadata and SPKI public keys at startup, and uses bounded KMS calls. ML-DSA signing uses the FIPS 204 `EXTERNAL_MU` representation so the existing PQCScan signature context is preserved; Ed25519 remains pure `RAW`. Every returned signature is still verified locally before it reaches the outbox.

The configuration contains no AWS secret or private key. Use an IAM workload role and restrict `kms:DescribeKey`, `kms:GetPublicKey`, and `kms:Sign` to the exact two key ARNs. KMS aliases, imported key material, wrong algorithms, disabled keys, and automatic fallback are rejected. The cloud-free test suite uses a fake KMS surface. The separate [AWS KMS qualification gate](AWS_KMS_QUALIFICATION.md) and [retained non-production deployment resources](../deploy/aws-kms/README.md) are implemented, but production approval still requires an authorized real-account run, regional availability/quota review, CloudTrail and alerting evidence, rotation/revocation procedures, and recovery testing.

## Google Cloud KMS result-signing adapter

The explicit `google_cloud_kms` adapter in `config/worker.google-cloud-kms.example.json` requires exact immutable CryptoKeyVersion resource names for `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` and `EC_SIGN_ED25519`. Startup verifies the parent signing purpose, provider-generated origin, enabled version, expected algorithm and protection level, returned resource name, requested public-key format, CRC32C, and runner-key encoding. Every sign request includes CRC32C; every response must confirm request verification and return the same version, protection level, exact signature size, and a matching signature CRC32C. Core verification remains the final gate.

Credentials come only from Google Application Default Credentials backed by an approved workload identity. Worker JSON contains no access token, service-account private key, or credential-file field. `SOFTWARE`, `HSM`, and `HSM_SINGLE_TENANT` are explicit adapter contracts; external-key-manager levels fail until separately reviewed. See the [qualification guide](GOOGLE_CLOUD_KMS_QUALIFICATION.md), [Terraform scaffold](../deploy/google-cloud-kms/README.md), and [ADR 0050](adr/0050-google-cloud-kms-hybrid-result-signing-adapter.md). A real authorized Google Cloud run and its operational evidence remain pending.

## Deliberately still pending

AWS and Google Cloud KMS result signing plus AWS KMS imported GitHub App signing are separate purpose-specific adapters, not universal custody answers. A portable on-premises provider must still pass the same semantic proof before being enabled. Workload TLS keys remain on their provider-neutral boundary. Complete provider audit correlation, independent production custodian approval, attestation policy, rotation/reimport/revocation telemetry, run-closure provider-token revocation, and issuer/enrollment integration remain outstanding. If another selected provider cannot protect ML-DSA-65 while preserving the required context, the deployment must use an approved PQC-capable HSM or isolated signing service; it must not silently downgrade the hybrid profile.
