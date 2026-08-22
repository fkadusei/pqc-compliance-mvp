# ADR 0088: Vault KV v2 webhook secret custody with certificate authentication

## Status

Accepted as a built, cloud-free-qualified concrete adapter. ADR 0089 now supplies authenticated append-only reference activation/revocation. Live Vault and production qualification remain open.

## Context

ADR 0066 established opaque versioned webhook-secret references, bounded active/previous overlap, fresh-copy resolution, immediate caller zeroing, and no fallback. Its only concrete resolver was `development_file`, which placed secret values in an API-readable evaluation file. On-premises and disconnected deployments need a concrete external custody path that does not require a static Vault token in configuration.

## Decision

Add `internal/secretprovider/vaultkvv2`. An operator-owned exact mapping binds one opaque reference to a fixed Vault KV v2 mount, path, field, and integer version. Webhook input and reference text cannot select a Vault path, field, role, server, or version.

The adapter uses a separately configured TLS 1.3 client lifecycle with an exact expected SPIFFE identity and pinned Vault server CA/name. It authenticates through one fixed Vault certificate-auth mount and role, receives a short-lived memory-only token with a 60-to-3600-second lease, keeps only a bounded token copy in process memory, coalesces concurrent login, and re-authenticates before expiry. Tokens never appear in configuration, PostgreSQL, logs, errors, metrics, or reports.

Each read uses the exact `/v1/{mount}/data/{path}?version={version}` request. The bounded JSON response must contain exactly one configured field, strict base64 secret material of 32-to-256 bytes, matching KV metadata version, `destroyed=false`, and no deletion time. Wrong media/status/version/field, extra secret fields, destroyed/deleted data, malformed material, provider errors, redirects, cancellation, or unavailable authentication return only `ErrWebhookSecretUnavailable`. An authentication denial invalidates the cached token; there is no development fallback.

The API enables this resolver only through explicit adapter `vault_kv_v2_cert` plus a strict private schema-1.0.0 configuration file containing no token or secret value. HTTPS is mandatory in the executable configuration. The package retains an explicit literal-loopback HTTP option only for isolated adapter tests and does not expose that option through the API loader.

## Consequences

- A concrete managed/on-premises custody adapter now implements the existing provider-neutral contract.
- Vault authentication uses workload certificate identity rather than a configured static Vault bearer secret.
- Secret values and Vault tokens remain transient process memory and are never persisted by PQCScan.
- Go and HTTP libraries may create transient immutable string/header copies that cannot be deterministically zeroed; short TTLs, bounded responses, process isolation, and no logging reduce that residual risk.
- Cloud-free fake-transport and strict-loader tests qualify contracts only. A real approved Vault deployment must retain policy denial, cert rotation/revocation, token expiry, audit correlation, HA/outage, throttling, backup/restore, upgrade, and compromise evidence.
- Authenticated append-only activation, emergency revocation, telemetry, and audit operations are implemented by ADR 0089; schema-3.0.0 route files no longer select reference authority.

## Rejected alternatives

- Store a Vault token, AppRole secret, webhook secret, or secret hash in PostgreSQL or API configuration.
- Let opaque references become Vault URLs or paths.
- Read an unversioned/latest KV value.
- Accept multiple fields from one Vault secret object.
- Retry through `development_file` when Vault fails.
- Describe fake-client tests as live Vault or production qualification.
