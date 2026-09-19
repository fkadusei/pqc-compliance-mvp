# Direct-TLS web runtime

## What it does

`PQC-043C2B4D4C` joins the production-shaped browser components into one direct network profile:

```text
Public user TLS port ──┐
                      ├── Go BFFs ── restricted PostgreSQL metadata
Private admin TLS port ┘        └── Vault Transit/KV material custody
                                      ↑
                           supervised profile and cleanup loop
```

The public and private ports have different origins, TLS certificates, identity profiles, route classes and cookie namespaces. The direct profile rejects proxy authority. Organizations that place an authenticated API gateway in front of PQCScan use the separate D4D profile documented in [Authenticated gateway and matched web packaging](AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md), rather than modifying this one.

## Current status

The composition is **locally qualified with synthetic external providers**. Real TLS and PostgreSQL are used. Vault, OIDC, dashboard-reader and provider-admission behavior is represented by strict production-class test adapters. D4D now supplies a separate authenticated-gateway contract and matched-image release workflow, but there is still no released production command, configuration file or published signed web image.

## Required construction authority

The future executable/configuration loader must supply:

- one exact organization identifier;
- the restricted `pqcscan_app` database connection, never the migration/admin connection;
- one already constructed D4A Vault store using approved TLS client-certificate lifecycle;
- distinct D1 public/private listener configurations and TLS 1.3 server certificates;
- one active production OIDC or SAML-brokered identity provider per plane matching the identity profile;
- public dashboard and private administration readers with production delegated service identity;
- separate governance and current-session resolvers for each plane;
- the exact private provider-management boundary;
- bounded D2/D3 operation, reconciliation, polling/backoff/jitter and shutdown settings.

These are programmatic contracts. Do not put database passwords, OIDC client secrets, Vault tokens, TLS private-key bodies or provider tokens in a future JSON configuration. Use the existing deployment custody and workload-identity boundaries.

## Startup and readiness

Startup performs these gates before listening:

1. Validate every tenant, plane, origin, provider, reader, gateway, timeout and TLS/listener contract.
2. Require the database connection to be exactly `pqcscan_app`, row security enabled, non-elevated and unable to delete/truncate/reference/trigger session/custody tables.
3. Start the D4B supervisor and both D1 listeners as one lifecycle.
4. Return `/livez` only while the joined runtime is serving.
5. Return `/readyz` only after both-plane cleanup succeeds and D4A Vault profile authority is current.

Any component stopping shuts down the pair and watchdog. The runtime destroys its cached Vault token and cannot be restarted; a process supervisor creates a new fully validated instance.

## Security behavior

- User and administration cookies are different even if an evaluation uses one IP with different ports; cookies are not port-scoped.
- User cookies cannot enter the private plane; admin cookies cannot enter the public plane.
- Provider, reader or maximum-profile-age descriptor mutation closes without invoking the changed adapter.
- Vault or PostgreSQL uncertainty makes the service unready without enabling fallback.
- Existing external sessions fail and revoke when exact material custody becomes unavailable.
- Probes accept only bodyless, cookieless GET and reveal no identifiers, counts or error details.
- The runtime stores no new data and never changes cryptographic posture.

## Local verification

Cloud-free and real-loopback race gate:

```sh
make test-web-direct-runtime
```

The disposable PostgreSQL integration is included in:

```sh
make postgres-test
```

The integration proves real D2/D3/session persistence, both TLS ports, external user/admin login, Vault ciphertext-only custody, provider routing, cross-plane denial, outage/recovery and coordinated shutdown. It uses synthetic external providers and is not production qualification.

## Production qualification still required

- released configuration loader and process command;
- approved TLS/private-key and Vault client-certificate lifecycle;
- production delegated dashboard/administration readers;
- real OIDC and SAML-brokered providers, rollover, logout and revocation;
- real Vault policy denial, audit, rotation, HA, backup/restore and upgrade;
- PostgreSQL HA/failover/PITR and capacity;
- multi-replica load, termination and rolling upgrade;
- protected-tag publication and independent verification of the matched frontend/executable image;
- native supported-browser and independent security approval.

Use [Production Qualification Plan](PRODUCTION_QUALIFICATION_PLAN.md) and [Production Qualification Evidence Template](PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md). A successful local integration is not production evidence.
