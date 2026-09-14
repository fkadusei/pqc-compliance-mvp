# ADR 0204: Joined direct-TLS web runtime

- **Status:** Accepted; implementation locally qualified with synthetic external providers
- **Date:** 2026-09-14
- **Slice:** `PQC-043C2B4D4C`

## Context

ADRs 0199 and 0200-0203 separately provide two direct-TLS listeners, safe D2/D3 PostgreSQL lifecycle stores, concrete Vault material custody and supervised readiness/reconciliation. They did not prove that one runtime could compose those boundaries without mixing user/admin authority, accepting an elevated database role, using the wrong cookie namespace, leaking material, or losing fail-closed behavior during an outage.

A direct deployment must construct rather than merely receive the D2/D3 stores so both BFFs demonstrably use the same restricted PostgreSQL connection and approved material adapter. It must preserve distinct user and administration origins, identity profiles, routes and cookies. It may accept already approved production identity, dashboard and provider-management adapters, but those adapters cannot change descriptors after startup. The runtime must remain provider-neutral and must not read secrets/configuration files or claim live-provider qualification.

## Decision

Add `internal/webdirectruntime` as a one-shot programmatic composition:

- one exact organization and one supplied restricted PostgreSQL connection create the common store plus separate user/admin D2 intent ledgers and D3 session-token ledgers;
- one D4A Vault store supplies both material contracts and transfers ownership to the runtime; shutdown calls terminal `Destroy` to clear its token/readiness state;
- each plane receives exactly one production OIDC or SAML-brokered provider matching its active identity profile, one appropriate production reader, governance resolver and current-session resolver;
- the runtime freezes provider/reader descriptors, validates request and response contracts around every call, and closes descriptor mutation before provider or reader access;
- BFF configuration is exactly production, direct TLS, browser-only, one host, no trusted proxy, correct organization/plane/origin, D2/D3 adapter names, public dashboard reader only and private administration reader only;
- the existing production provider boundary remains mandatory and must match the exact private origin and organization;
- one D4B supervisor joins both plane reconcilers under an outer 1-to-30-second cycle, attempts both even when one fails, and requires both plus current shared Vault profile for readiness;
- minimal bodyless/cookieless `GET /livez` and `/readyz` probes exist on both listeners. Liveness means the joined process is serving; readiness requires the running D4B supervisor and current profile. Probe errors are generic and identifier-free;
- either listener or supervisor stopping cancels the complete graph. Runtime shutdown waits within a fixed bound, destroys Vault state and cannot restart the same HTTP servers or custody instance.

Before either listener opens, a bounded PostgreSQL authority check requires `current_user = pqcscan_app`, `row_security=on`, no superuser, `BYPASSRLS` or inherited-role authority, and no DELETE/TRUNCATE/REFERENCES/TRIGGER privilege on `web_authentication_intents`, `web_session_token_custody` or `web_sessions`. The migration/admin DSN therefore cannot become runtime authority.

## Cookie separation correction

The joined test exposed that the general external-login BFF used the private administration cookie names for a production user plane. D1 correctly treated them as cross-plane and would reject the authenticated user request. Production external-user BFFs now use `__Host-pqcscan-user-login`, `__Host-pqcscan-user-session` and `__Host-pqcscan-user-csrf`; production administration and existing private provider-management routes retain the private names. Evaluation behavior remains unchanged. Cookie names remain host-only and ports never create cookie isolation.

## Data, authority and failure behavior

The runtime stores no new data. PostgreSQL retains only the D2/D3/session metadata already approved; Vault KV retains only D4A safe authority and ciphertext. Runtime status contains two booleans. It does not log or expose tenant, subject, reference, digest, cleanup count, provider response, token, nonce, verifier, cookie, Vault token, database credential, private key or raw error.

Tenant, actor and roles come from the injected authenticated governance/session resolvers and are defensively checked by the BFF. Provider output cannot supply organization or role. Network, TLS, origin and access-plane authority come from D1 and immutable runtime configuration. The target, browser, provider and tenant cannot select database role, Vault path/key/profile, adapter, listener or algorithm.

Vault/profile/PostgreSQL uncertainty closes READY. Material operations and active external sessions fail closed; the BFF revokes a session when exact custody becomes unavailable. No local, memory, file, managed-local, other-provider or gateway fallback occurs. The service remains live while D4B retries.

## Crypto agility

D4C adds no new algorithm. `internal/webdirectruntime/runtime.go` is registered under existing `browser-tls13-x509-v1` because it carries the two reviewed TLS configurations into D1. Vault cryptography remains `vault-transit-aes256-gcm96-kvv2-v1`; browser correlation, PKCE and provider-protocol profiles remain independently versioned. No algorithm is tenant-selected.

## Consequences and limitations

Race tests cover exact construction, plane/provider/profile/reader/gateway/custody substitution, typed/mutable adapters, current output validation, body/cookie probe denial, live readiness projection, pair failure, terminal Vault destruction and one-shot serving. A disposable PostgreSQL 17 plus real loopback TLS integration exercises both READY probes, user and administrator external login, distinct cookies, D2 consume, D3 store/bind, active sessions, private provider routing, public/private route and cookie denial, ciphertext-only Vault KV, database secret absence, Vault outage to UNREADY/session revocation/cleanup, recovery and coordinated shutdown. It separately proves the app role succeeds and admin role fails startup authority.

The Vault, OIDC providers, dashboard/administration readers and provider admission used in the joined integration are production-class synthetic adapters. D4C does not provide a configuration loader, released executable/image, static frontend artifact, production mTLS reader/provider implementation, authenticated gateway, live Vault/IdP, HA/load/upgrade or independent approval. D4D owns authenticated-gateway profile and signed matched packaging. B4E retains live-provider/Vault/PostgreSQL operational qualification.
