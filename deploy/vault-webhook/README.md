# Vault KV v2 webhook secret resolver

This profile enables the concrete `vault_kv_v2_cert` adapter without placing a Vault token or webhook secret in PQCScan configuration.

The Vault deployment must provide:

- TLS with an operator-pinned CA and exact server name;
- certificate authentication for the exact PQCScan API workload identity;
- a short token TTL between 60 and 3600 seconds;
- least-privilege read access only to the mapped KV v2 paths;
- no wildcard mount/path authority beyond reviewed mappings;
- one secret field named by configuration, normally `secret_base64`;
- immutable version reads, with deleted/destroyed versions denied;
- Vault audit devices, revocation, HA, backup/restore, and incident controls; and
- independent production approval and retained live qualification evidence.

The webhook secret value is stored in Vault as strict standard base64 encoding of 32-to-256 bytes. PQCScan requests one exact KV version and rejects latest/unversioned reads, additional secret fields, version substitution, deleted/destroyed data, redirects, and provider detail.

Configure the API with:

```text
PQC_API_GITHUB_WEBHOOK_SECRET_ADAPTER=vault_kv_v2_cert
PQC_API_GITHUB_WEBHOOK_VAULT_FILE=/etc/pqcscan/vault-webhook.json
```

The configuration file must be a bounded private regular non-symlink file. It contains mappings and TLS paths only. It must never contain a Vault token, AppRole secret, webhook secret, private key body, or fallback adapter.

See `config.example.json` and ADR 0088. This repository currently cloud-free-qualifies the adapter and loader. Live Vault policy, rotation, revocation, audit, outage, HA, and upgrade qualification remain required.
