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

`PQC_API_GITHUB_DISCOVERY_FILE` must use schema 3.0.0, illustrated by `github-discovery.example.json`. It contains route/repository mapping only and forbids `secret_references`. Before enabling provider ingress, an authenticated organization administrator registers the initial opaque reference through the activation route documented in `docs/CONTROL_PLANE_API.md`. Every API replica then derives active/previous authority from PostgreSQL migration 023 at request time. Emergency revocation takes effect on the next request without replacing the route file or restarting a replica.

The configuration file must be a bounded private regular non-symlink file. It contains mappings and TLS paths only. It must never contain a Vault token, AppRole secret, webhook secret, private key body, or fallback adapter.

See `config.example.json`, `github-discovery.example.json`, ADR 0088, and ADR 0089. The adapter/loader are cloud-free qualified and authenticated reference governance is Docker-PostgreSQL locally qualified. Live Vault policy, secret/certificate/token rotation and revocation, external audit correlation, outage, HA, and upgrade qualification remain required.
