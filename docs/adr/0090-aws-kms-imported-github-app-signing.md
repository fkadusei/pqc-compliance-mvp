# ADR 0090: AWS KMS imported GitHub App RSA signing

## Status

Accepted as built and cloud-free qualified. Local CloudFormation lint/Guard validation passes. The exact evaluation key has an escrow-confirmed non-expiring import, matching fingerprint, KMS signature, collector path, and full worker acquisition/scan/signed-acceptance evidence. Managed result keys, crash uncertainty handling, rotation/reimport, egress, outage/recovery, independent custody approval and production qualification remain open.

## Context

The broker's `AppDigestSigner` contract already owns exact RS256 JWT input, exposes only a public RSA key plus SHA-256 digest signing, and verifies every signature before provider use. The only executable signer was `development_rsa_file`, leaving the GitHub-generated private key readable by the broker process.

GitHub requires RS256 and generates each App private key itself while retaining only the public half. GitHub does not document registration of an arbitrary KMS-generated public key. Consequently, an `Origin: AWS_KMS` RSA key cannot authenticate an existing GitHub App. AWS KMS supports imported RSA private key material, but requires durable external escrow so the same material can be reimported. PQCScan's private-key invariant prohibits its code, repository, workloads, logs, reports, audit and tests from handling that import material.

PQCScan never handles that body.

## Decision

Add `internal/keyprovider/awskmsapp` as an `AppDigestSigner` adapter and `internal/appsigning` as the shared closed configuration/factory used by both broker executables.

AWS mode accepts only:

- adapter `aws_kms_imported_rsa`;
- one exact AWS Region and immutable KMS key ARN;
- GitHub's base64 SHA-256 fingerprint of the DER SPKI public key (`ExpectedPublicKeySHA256`); and
- a 1-to-60-second operation timeout.

It uses the standard AWS SDK workload-credential chain and accepts no AWS credential field or development key file. Startup calls `DescribeKey` and `GetPublicKey` and requires a customer-managed, single-Region, enabled `Origin: EXTERNAL`, non-expiring RSA-2048/3072/4096 `SIGN_VERIFY` key supporting only the required RS256 operation. The SPKI must be strict RSA with exponent 65537, match the declared KMS key spec, and match GitHub's pinned fingerprint. Aliases, AWS-generated origin, expiring/pending/disabled/multi-Region/wrong-purpose keys and metadata substitution fail closed.

Signing sends exactly the 32-byte SHA-256 digest using KMS `MessageType: DIGEST` and `RSASSA_PKCS1_V1_5_SHA_256`. The returned key ARN, algorithm, signature length and local PKCS#1 v1.5 verification must all match before the JWT source can use the signature. Provider errors remain generic and there is no fallback to `development_rsa_file`.

Broker configuration advances to schema 4.0.0 for the Unix-socket broker and 2.0.0 for the collector broker. Production mTLS examples use AWS KMS; the explicit local example retains the development adapter.

Add a review-first CloudFormation template that creates one retained `Origin: EXTERNAL` signing-only RSA key in `PendingImport`, requires separate runtime/importer role ARNs, restricts runtime signing by KMS message-type and algorithm condition keys, requires strong import wrapping, authorizes import only when `kms:ExpirationModel` is `KEY_MATERIAL_DOES_NOT_EXPIRE`, and creates no alias, IAM identity, secret or credential. Metadata access remains separate so the import-only condition cannot accidentally block safe custodian verification. Key generation, conversion, wrapping, import, escrow, temporary-copy destruction and GitHub fingerprint comparison remain an external key-custodian ceremony outside PQCScan.

## Consequences

- Running brokers no longer require the GitHub App private-key file when AWS mode is selected.
- The runtime can use only one exact KMS ARN, Region, public fingerprint, digest mode and RS256 algorithm.
- Deleted/expired imported material, disabled keys, KMS outage, permission loss or invalid provider output stops JWT issuance without file fallback.
- A GitHub key rotation requires a new GitHub-generated key, separate imported KMS key/ARN, fingerprint qualification, bounded dual-key rollout, GitHub acceptance, then explicit old GitHub/KMS revocation.
- This adapter does not make the key AWS-generated or eliminate external escrow. It does not qualify the custodian ceremony, AWS account, GitHub App, egress, CloudTrail correlation, HA, recovery, cost or production operations.
- AWS applies FIPS 186-5 prime-factor validation to imported RSA keys. A GitHub-generated key that AWS rejects makes this adapter unavailable for that key; PQCScan must not alter material or weaken validation to force compatibility.
- The provider-required RS256 algorithm remains registered crypto-agility debt and does not weaken the separate ML-DSA-65+Ed25519 result profile.

## Rejected alternatives

- Use an AWS-generated RSA KMS key that GitHub cannot associate with the App.
- Let PQCScan import, convert, wrap, escrow, delete or log the GitHub private key.
- Configure an alias or unpinned public key instead of an immutable ARN and GitHub fingerprint.
- Accept an expiring import, multi-Region key, encryption key, RSA-PSS substitution, RAW message mode or provider-selected algorithm.
- Fall back to the development file if KMS or imported material is unavailable.
- Describe cloud-free fake-client or template validation as live AWS/GitHub qualification.
