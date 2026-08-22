# Google Cloud KMS result-signing qualification

## Scope

This gate qualifies only the worker's `ML-DSA-65+Ed25519-v1` result-signing custody path. It does not qualify repository credentials, workload TLS private keys, certificate issuance, user identity, or remediation authority.

Execute it within the master [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md) and record sanitized results using the [evidence template](PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

The adapter requires two exact immutable CryptoKeyVersion resource names. At startup it verifies the parent purpose, version state, algorithm, expected protection level, provider-generated origin, returned resource names, public-key formats, and CRC32C. It rejects versionless keys, imported or reimportable material, external-key-manager protection levels, disabled versions, metadata substitution, corruption, and automatic fallback. Every provider signature is checked for response authority and CRC32C, then verified locally before outbox persistence.

## Permanent cloud-free gate

Run this before every provider change:

```bash
make test-signing-custody
```

This uses a four-operation fake KMS API and requires no Google Cloud account, credentials, network, or cost. It proves external-mu context preservation, pure Ed25519 behavior, exact key-version pinning, public-key parsing, request/response checksums, defensive copies, signature-size checks, and hybrid local verification.

## Explicit live gate

Provision an approved non-production environment using `deploy/google-cloud-kms`. Authenticate through Application Default Credentials backed by an approved user federation or workload identity; never put a service-account private key in this repository or worker JSON. Set:

```bash
export PQC_GOOGLE_KMS_ML_DSA_65_KEY_VERSION="projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/ML_KEY/cryptoKeyVersions/1"
export PQC_GOOGLE_KMS_ED25519_KEY_VERSION="projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/ED_KEY/cryptoKeyVersions/1"
export PQC_GOOGLE_KMS_PROTECTION_LEVEL="SOFTWARE"
make test-google-cloud-kms-live
```

Use `HSM` when qualifying HSM-backed versions. Selecting the live build tag makes missing values fail the run; the test never skips. A pass proves the real provider produced signatures compatible with PQCScan's current canonical profile. It does not by itself make the deployment production-ready.

## Evidence required before production approval

Retain an approved record of:

- project, location, exact key and version names, algorithms, protection levels, creation origin, and registered public-key digests;
- the reviewed Terraform plan, provider version, custom-role permissions, key-level IAM bindings, and absence of long-lived service-account keys;
- a passing live gate plus negative tests for denied authority, disabled versions, corruption, throttling, deadlines, and wrong region/project/version;
- Cloud Audit Logs correlation from runner, job and signed-result events to both KMS sign operations without recording scan evidence or credentials;
- quota, latency, availability, cost, regional residency, incident response, revocation, version registration, overlap, rollback, retention, and destruction procedures;
- separation of key administration, runner operation, audit review, and production approval.

The current repository supplies the adapter, cloud-free conformance suite, Terraform qualification scaffold, and opt-in live harness. No real Google Cloud qualification has been executed or claimed here.
