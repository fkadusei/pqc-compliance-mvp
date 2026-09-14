# Vault web material custody

## Purpose and current status

`PQC-043C2B4D4A` provides the first concrete external store for confidential browser login and identity-provider session material. It is **built and cloud-free tested**. It is not yet joined to a deployable web listener and has not been production-qualified against an organization's Vault cluster.

The adapter protects two short-lived data classes:

- authentication intent: OIDC nonce and PKCE verifier;
- external session: identity-provider access token and optional refresh token.

PostgreSQL continues to store only safe lifecycle metadata and opaque references. Vault KV v2 stores a safe authority envelope and Vault Transit ciphertext. The browser never receives provider tokens.

## Required Vault profile

Use a dedicated Transit key and certificate-auth role for PQCScan web custody. Do not reuse GitHub App signing, scan-result signing, TLS leaf, webhook HMAC, recovery, database or other application keys.

The exact profile is:

| Setting | Required value |
|---|---|
| Transport | HTTPS with TLS 1.3 client configuration and trusted Vault server identity |
| Vault authentication | TLS certificate auth; 60-3,600 second token lease |
| Token authority | `service` token with the exact sorted configured policy set |
| Transit key type | `aes256-gcm96` |
| Transit derived | `false` |
| Transit exportable | `false` |
| Plaintext backup | `false` |
| Transit key deletion | `false` |
| KV engine | version 2 |
| KV `cas_required` | `true` |
| KV `max_versions` | `1` |

The implementation refuses material operations until it reads and verifies this profile. The profile assertion must be refreshed within a configured 5-second to 5-minute bound; operations close when it becomes stale even if supervision fails. ADR 0203 supplies continuous preflight/reconciliation and ADR 0204 now joins it to locally qualified direct-TLS readiness with synthetic Vault behavior. Live Vault qualification remains B4E.

## Least-privilege Vault policy shape

Replace the illustrative mount, key and prefix names with one operator-approved fixed deployment mapping. The runtime needs no list, export, key-create, key-update, restore or arbitrary decrypt capability.

```hcl
path "auth/pqcscan-web-cert/login" {
  capabilities = ["update"]
}

path "transit/keys/pqcscan-web-material" {
  capabilities = ["read"]
}

path "transit/encrypt/pqcscan-web-material" {
  capabilities = ["update"]
}

path "transit/decrypt/pqcscan-web-material" {
  capabilities = ["update"]
}

path "pqcscan-web-kv/config" {
  capabilities = ["read"]
}

path "pqcscan-web-kv/data/pqcscan/web/*" {
  capabilities = ["create", "read"]
}

path "pqcscan-web-kv/metadata/pqcscan/web/*" {
  capabilities = ["delete"]
}
```

The Vault operator must bind the policy to a narrowly scoped certificate-auth role. PQCScan configuration contains the role name and fixed paths, never a Vault token. Certificate/private-key material remains deployment-managed through the existing TLS lifecycle boundary and must not be pasted into JSON, command history, tickets, logs or Git.

## Data flow

1. PQCScan authenticates to the fixed Vault certificate-auth endpoint and keeps the short-lived token only in process memory.
2. PQCScan canonicalizes safe organization, access-plane, browser-origin, provider and intent/session authority.
3. Vault Transit encrypts the bounded material with that authority as AEAD additional authenticated data.
4. PQCScan writes only the labelled authority and Vault ciphertext to a digest-derived KV path using create-only `cas=0`.
5. Read/load recomputes the same authority. A changed tenant, plane, origin, provider, reference, token profile or expiry cannot decrypt the ciphertext.
6. Cleanup permanently deletes KV metadata and all versions. The deployment Transit key is not deleted.

D2 intent consumption deletes the KV record before returning decrypted one-use material. A process failure in that narrow interval may force login to restart, but cannot replay the intent. D3 session validation decrypts and verifies the token envelope so corrupted material cannot be reported healthy.

## Safe validation now

Run:

```sh
make test-web-material-custody
```

This uses a deterministic in-process Vault protocol double. It exercises certificate-login request shape, exact preflight, Transit AAD, KV create/read/permanent-delete behavior, reconstruction, concurrent create, authority/ciphertext substitution, expiry, response bounds and secret-safe errors. Synthetic token and nonce canaries are asserted absent from every KV write.

This test does not prove a live Vault cluster, certificate lifecycle, policy denial, audit correlation, HA, backup/restore, upgrade, throttling, latency or customer deployment. Those require the retained B4E qualification plan and independent approval for the exact deployment profile.

## Production qualification checklist

Before enabling this adapter in production, retain evidence for:

- exact Vault edition/version and supported lifecycle;
- TLS trust, client-certificate issuance, renewal and revocation;
- certificate-auth role constraints and short token TTL;
- Transit key metadata, rotation and non-exportability/non-backupability;
- KV v2 CAS/version settings and least-privilege denial tests;
- ciphertext-only storage, audit redaction and correlation;
- replica concurrency, process loss and reconciliation;
- Vault leader failover, sealed/outage behavior and recovery;
- backup/restore and deletion semantics for KV ciphertext;
- load, throttling, latency and capacity bounds;
- upgrade and rollback behavior;
- incident response, role/key revocation and independent security approval.

Use [Production Qualification Plan](PRODUCTION_QUALIFICATION_PLAN.md) and [Production Qualification Evidence Template](PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md). A completed local test or prepared runbook is not production evidence.

## References

- [HashiCorp Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit)
- [HashiCorp Vault KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)
- [HashiCorp Vault certificate-auth API](https://developer.hashicorp.com/vault/api-docs/auth/cert)
- [ADR 0202](adr/0202-vault-transit-kv-web-material-custody.md)
