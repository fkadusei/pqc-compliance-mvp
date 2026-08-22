# Vault webhook custody live qualification

## Status and scope

This is an executable future runbook, not retained evidence of a successful live qualification. It qualifies the concrete `vault_kv_v2_cert` webhook-secret resolver, Vault policy, certificate authentication, token lifecycle, version governance, audit correlation, and recovery for one exact deployment profile. It does not qualify GitHub delivery, workload PKI, result signing, or the whole platform.

Use the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and create a restricted evidence record from the [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Prerequisites

- An approved non-production Vault Enterprise or production-representative OSS cluster with TLS, audit devices, HA, backup and restore procedures.
- An exact Vault namespace, certificate-auth mount, role, KV v2 mount, path allowlist, secret field and immutable versions.
- Approved client certificate issuance and revocation with an exact SPIFFE identity and client-auth EKU.
- A temporary webhook-secret pair containing 32–256 random bytes encoded as strict standard base64. Do not use a production GitHub secret.
- A released PQCScan API image by immutable digest, reviewed configuration, restricted egress, and a test PostgreSQL environment.
- Named Vault, platform, security, audit and recovery operators.

Never place the Vault token, webhook secret, client private key, raw provider response, or private scan evidence in shell arguments, environment variables, logs, screenshots or the evidence package.

## Qualification procedure

1. Record the Vault version, cluster/namespace, TLS trust anchor digest, auth mount, exact policy/role names, KV mount/path mapping and immutable secret version numbers.
2. Review effective policy. The API identity must read only the mapped KV v2 data paths and use only the exact certificate-auth role. Deny metadata enumeration, writes, deletes, undeletes, destruction, unrelated paths, broad token creation and administrative APIs.
3. Run the permanent cloud-free custody gate from the exact release commit:

   ```bash
   make test-signing-custody
   make test-local
   ```

4. Deploy the API with `PQC_API_GITHUB_WEBHOOK_SECRET_ADAPTER=vault_kv_v2_cert` and the bounded mapping/TLS file. Confirm configuration contains no token or secret and the runtime has no development fallback.
5. Resolve the exact active version and process a synthetic authenticated delivery. Correlate the PQCScan request/event ID with Vault certificate-login and KV-read audit event identifiers.
6. Repeat concurrently from at least two API replicas. Confirm token coalescing remains instance-local, tenant/integration mappings do not cross, and no raw value appears in output.
7. Activate the next exact secret version through the built authenticated governance route. Exercise expected-version conflict, bounded previous-version overlap, expiry and emergency revocation, then verify the old version and historical rollback are denied across replicas.

## Mandatory denial tests

- wrong client certificate, SPIFFE identity, EKU, CA, server name and expired/revoked certificate;
- wrong namespace, auth role, mount, path, field or secret version;
- unversioned/latest reads, missing, deleted or destroyed versions, extra secret fields and malformed base64;
- cross-tenant/integration reference substitution and replay with changed content;
- policy access to an unrelated KV path and every write/destructive operation;
- redirect, TLS downgrade, untrusted CA, provider detail leakage and configuration fallback;
- revoked/expired Vault token and revoked certificate before secret resolution.

Every case must fail closed without accepting the delivery or exposing provider details.

## Rotation, outage and recovery

- Rotate secret version, API client certificate and Vault auth-role policy separately. Prove bounded overlap where required and explicit denial after removal.
- Restart and fail over Vault nodes during fresh resolution, then repeat with a valid cached token and after token expiry.
- Exercise sealed/unavailable Vault, DNS/TLS failure, throttling, latency and recovery without restarting the API when the supported lifecycle promises recovery.
- Restore the approved test namespace or cluster from backup and verify version identity, policy and audit continuity before accepting a delivery.
- Perform a supported Vault upgrade and rollback drill using the exact operator procedure.

## Pass criteria

Qualification passes only when the exact approved configuration completes all positive and negative cases; least privilege, audit correlation, rotation/revocation, HA/outage, backup/restore and upgrade evidence is retained; no prohibited material appears; and independent security and operations reviewers approve the record. A blocked or skipped mandatory case is not a pass.
