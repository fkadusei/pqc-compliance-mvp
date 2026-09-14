# Key management and KMS

ADR 0201 introduces `session-token-custody-v1` as an external material-custody boundary, not a license to place OAuth/OIDC tokens directly into KMS signing APIs or PostgreSQL. A concrete adapter may use Vault, HSM/KMS-backed envelope encryption or an organization service, but it must register the exact confidentiality/integrity algorithm and key authority, bind organization/plane/origin/provider/session plus token profile/expiry, keep plaintext out of logs/backups, support rotation and verified deletion, and fail without fallback. The current repository supplies the coordinator and test seam only; D4 must select and qualify concrete adapters.

- **Audience:** cryptographic custodians, security architects, platform administrators, and operators
- **Applies to:** source `0.100.0`
- **Status:** Provider-neutral contracts built; selected local and AWS qualification evidence exists; complete production qualification remains provider/profile specific
- **Last reviewed:** 2026-09-01

## First principle: separate keys by purpose

PQCScan does not have one universal “KMS key.” Different cryptographic operations have different authorities, algorithms, lifecycles, and compromise consequences. They must remain separate.

| Use case | Current profile | Private-key location | Current status |
|---|---|---|---|
| Worker result authenticity | Hybrid `ML-DSA-65+Ed25519-v1` | Provider-neutral non-exportable signing boundary; evaluation adapters also exist | Contract built; AWS/Google adapters cloud-free qualified; live production qualification pending |
| GitHub App JWT signing | RSA/RS256 with imported RSA key | External custodian escrow plus AWS KMS imported key material | Exact evaluation qualification completed; rotation/reimport and production approval pending |
| Workload TLS identity | Current TLS/certificate profile, presently ECDSA P-384 in local qualification | Issuer/provider or node-generated CSI custody | Local Vault/cert-manager lifecycle qualified; production CA/platform qualification pending |
| Webhook secret retrieval | Vault KV v2 certificate-authenticated resolver | Vault; secret used briefly in memory | Adapter built/cloud-free qualified; live Vault qualification pending |
| Browser/session/password cryptography | Versioned entries in the crypto-agility catalog | Application/session or verifier custody, never generic settings | Built foundations vary by profile; production custody/qualification pending |

Review [Signing custody](../SIGNING_CUSTODY.md) and [Cryptographic agility](../CRYPTO_AGILITY.md) before selecting a provider.

## Non-negotiable custody rules

- PQCScan never ingests, decodes, fingerprints, stores, attaches, transmits, or logs private-key bodies.
- Configuration contains immutable key handles or secret references, not key or secret values.
- Algorithms and key authorities come from authenticated, versioned governance—not targets, tenants, browser fields, or provider event bodies.
- A configured secure provider never falls back to a development file adapter.
- Verify public key, algorithm, purpose, region/project, origin/protection level, enabled state, and provider response for every operation.
- Separate signing, TLS, webhook, encryption, and recovery authorities.
- Register every product cryptographic use and migration path in the crypto-agility catalog.

## Provider selection

Choose an adapter per deployment and use case, not per request:

| Provider | Suitable deployments | Repository guidance |
|---|---|---|
| AWS KMS | AWS-hosted/BYOC or approved external access | [AWS result signing qualification](../AWS_KMS_QUALIFICATION.md), [AWS deployment scaffold](../../deploy/aws-kms/README.md) |
| AWS KMS imported RSA | GitHub App signing with external custodian escrow | [AWS KMS GitHub App qualification](../AWS_KMS_GITHUB_APP_QUALIFICATION.md), [deployment scaffold](../../deploy/aws-kms-github-app/README.md) |
| Google Cloud KMS | Google Cloud-hosted/BYOC or approved external access | [Google Cloud qualification](../GOOGLE_CLOUD_KMS_QUALIFICATION.md), [deployment scaffold](../../deploy/google-cloud-kms/README.md) |
| Vault | On-premises, air-gapped, multi-cloud, or customer-managed custody | [Vault webhook adapter](../../deploy/vault-webhook/README.md), [Vault qualification runbook](../qualification/VAULT_WEBHOOK_LIVE_QUALIFICATION.md), [workload PKI runbook](../qualification/WORKLOAD_PKI_QUALIFICATION.md) |
| Customer HSM or KMS | Regulated/customer-specific deployments | Implement behind the provider-neutral contract and qualify exact algorithms, identities, denial behavior, audit, rotation, outage, and recovery before selection |

Provider scaffolds are review-first infrastructure, not deployed or production-qualified resources by themselves.

## Rotation and replacement

Every cryptographic use must identify:

1. active profile and algorithm;
2. authority source and immutable key handle;
3. public-key or certificate identity;
4. overlap rules for old/new verification or trust;
5. activation and rollback boundaries;
6. revocation/disable behavior;
7. retained audit and verification history;
8. successor algorithm and migration plan.

Signing-key rotation must preserve verification of retained historical results without allowing old keys to issue new results. TLS rotation must preserve bounded trust overlap and reject role, tenant, or purpose substitution. Imported-key replacement must independently confirm the public fingerprint before activation and protect external escrow.

Use provider references for operational detail: [AWS KMS key rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html), [AWS imported key material](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html), [Google Cloud KMS rotation](https://docs.cloud.google.com/kms/docs/key-rotation), [Google Cloud protection levels](https://docs.cloud.google.com/kms/docs/protection-levels), [Vault Transit](https://developer.hashicorp.com/vault/docs/secrets/transit), and [Vault PKI](https://developer.hashicorp.com/vault/docs/secrets/pki).

## Least-privilege checklist

- One workload identity per component and role.
- Exact key-resource scope; no wildcard signing authority.
- Only the required operation, such as signing or public-key read.
- No key creation, deletion, policy administration, export, or grant administration in runtime roles.
- Exact region/project/tenant and provider endpoint policy.
- Private or explicitly governed egress.
- Provider audit enabled and correlated with PQCScan run/job authority using safe identifiers.
- Denial tests for wrong key, wrong region/project, wrong role, disabled/revoked key, altered algorithm, expired identity, and unavailable provider.

## Production qualification

Cloud-free tests validate contracts and provider-response verification. Live qualification additionally requires approved resources, temporary workload identity, least-privilege positive and denial evidence, throttling/quota behavior, latency, audit correlation, rotation/revocation, outage/recovery, upgrade/rollback, cost controls, and independent approval.

Do not copy live identifiers, credentials, CloudTrail payloads, secret values, or restricted evidence into the repository. Record only sanitized evidence references in the approved evidence system using [Production qualification evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Standards references

- [NIST SP 800-57 Part 1 Revision 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final): general key-management guidance.
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-DSA standard.
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM standard.

PQCScan’s versioned cryptographic profiles and qualification evidence—not a generic standards link—determine what the product can issue or verify.
