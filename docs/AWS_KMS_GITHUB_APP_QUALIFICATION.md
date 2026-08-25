# AWS KMS imported GitHub App signing qualification

## Scope and status

This runbook qualifies only the broker's imported-key AWS KMS RS256 signing path and its pairing with one exact GitHub App key. It does not qualify webhook custody, repository permissions, workload PKI, result signing, PostgreSQL, Kubernetes, or the whole platform.

The adapter, cloud-free suite, retained scaffold, Guard checks, and opt-in KMS, token, collector, and worker live gates are built. The exact evaluation profile has an escrow-confirmed non-expiring import, matching fingerprint, sanitized CloudTrail events, broker-role signing, exact token scope, governed observation/dispatch, and a complete worker acquisition/scan/hybrid-sign/outbox/PostgreSQL-acceptance path. Migrations 024 and 025 pass the exact live worker and collector gates with secret-free AUTHORIZED/ISSUED/CLEANUP_CONFIRMED state, broker-owned cleanup and no token canary. ADR 0095 keeps that secret-free behavior as the built/default credential-recovery profile and reserves encrypted recovery as unimplemented. No private body, wrapped material, import token, JWT, provider token or repository content entered retained evidence. Managed result keys, reimport, rotation, released workload deployment, restricted egress, outage/recovery and production qualification remain. Follow the master [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md) and use the restricted [Evidence Template](PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Permanent cloud-free gate

```bash
make test-signing-custody
go test ./deploy/aws-kms-github-app ./internal/keyprovider/awskmsapp ./internal/appsigning
```

This proves immutable ARN/Region/fingerprint pinning, EXTERNAL/non-expiring/single-Region/signing-only metadata, exact DIGEST/RS256 requests, response authority, local signature verification, closed provider errors and no fallback. It uses generated test keys and a fake KMS API.

## Entry criteria

- An approved non-production AWS account/Region and exact broker workload role.
- A separate approved key-importer/custodian role and two-person import procedure.
- A dedicated synthetic GitHub App installed only on approved test repositories with contents-read scope.
- A newly generated GitHub App private key, fingerprint and matching RSA key spec under approved external custody.
- Confirmation that AWS accepts the GitHub-generated key under its imported-RSA FIPS 186-5 validation; rejection is a closed provider-compatibility blocker.
- A reviewed CloudFormation change set for `deploy/aws-kms-github-app/cloudformation.yaml`.
- CloudTrail access, KMS/GitHub audit access, restricted KMS/GitHub egress, quota/cost limits, incident contacts and rollback authority.
- An approved durable escrow/reimport design. AWS states that imported material must be maintained outside KMS for durability.

No private-key body, wrapped key, import token, JWT, signature, installation token, AWS credential or provider response may enter this repository or the qualification evidence.

## External import ceremony

The independent custodian follows the official AWS imported-key documentation from a separate secured environment. The ceremony must record identifiers and approvals only, not material. It must prove:

- selected `RSAKeySpec` matches the GitHub-generated key;
- RSA-4096 plus `RSA_AES_KEY_WRAP_SHA_256` protects import;
- both the AWS key policy and import request enforce `KEY_MATERIAL_DOES_NOT_EXPIRE`;
- temporary working copies are destroyed under policy;
- required escrow remains separately protected;
- KMS `GetPublicKey` DER-SPKI SHA-256 fingerprint equals GitHub's fingerprint; and
- the broker role cannot call import, delete, decrypt, grant or administration operations.

## Explicit KMS live gate

After temporary workload authentication and the exact imported key are approved:

```bash
export PQC_AWS_REGION="us-east-1"
export PQC_AWS_KMS_GITHUB_APP_KEY_ARN="arn:aws:kms:us-east-1:111122223333:key/KEY_ID"
export PQC_GITHUB_APP_PUBLIC_KEY_SHA256="BASE64_SHA256_FINGERPRINT_FROM_GITHUB"
make test-aws-kms-app-live
```

The tagged test fails rather than skips when configuration is missing. It signs one fixed digest and verifies outside KMS without emitting material or contacting GitHub.

Passing it qualifies only the KMS adapter path.

After that gate, the separate opt-in GitHub positive-path gate requires the exact approved App, installation and repository inputs. It issues one read-only token, verifies that `/installation/repositories` exposes exactly the approved private repository, revokes the token, and requires bounded 401/403 denial. It records only sanitized provider request IDs.

```bash
make test-github-app-live
```

Passing it does not qualify the governed collector or the complete operational profile.

The next opt-in gate uses disposable PostgreSQL plus the same exact KMS/GitHub profile to qualify server-selected collector authority, migration-025 AUTHORIZED/ISSUED/CLEANUP_CONFIRMED state, broker-owned immediate token revocation, normalized observation, terminal coverage and scan-job dispatch:

```bash
make test-github-collector-live
```

Passing it still does not execute the scan worker or qualify encrypted crash-time token custody, released workload transport or production deployment.

The final evaluation gate executes the collector-created immutable job through GitHub materialization, deterministic scanning, hybrid evaluation signing, durable outbox and PostgreSQL acceptance:

```bash
make test-github-worker-live
```

Passing it does not qualify released workload transport, managed result custody or crash-time active revocation.

## Mandatory negative and lifecycle tests

- wrong account, Region, key ARN, fingerprint, key spec, origin, usage, state, expiration model and multi-Region status;
- denied `DescribeKey`, `GetPublicKey` and `Sign`, plus attempted decrypt, grant, import and deletion from the broker role;
- RAW message type, RSA-PSS/wrong algorithm, key/algorithm response substitution and invalid signature;
- imported material deletion/reimport, disabled key, KMS timeout/throttling/outage and recovery;
- two-key GitHub/KMS rotation with old/new overlap, new acceptance, old GitHub deletion and old KMS disablement;
- exact GitHub installation-token request and denied repository/permission/identity substitution;
- CloudTrail, PQCScan and GitHub audit correlation without JWT/signature/token/provider bodies; and
- broker restart, replica rollout, restricted egress, quota, latency, cost and incident drill.

## Pass criteria

The exact AWS/GitHub profile passes only after KMS and GitHub positive/negative paths, import/reimport custody, rotation/revocation, outage/recovery, audit correlation, egress and operations evidence is retained and independently approved. Template validation or the KMS-only live gate is insufficient.
