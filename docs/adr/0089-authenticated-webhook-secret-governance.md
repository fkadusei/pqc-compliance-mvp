# ADR 0089: Authenticated append-only webhook-secret governance

## Status

Accepted as built and Docker-PostgreSQL locally qualified. Live Vault and GitHub qualification remain open.

## Context

ADRs 0066 and 0088 established bounded active/previous secret references and concrete Vault KV v2 custody, but schema-2.0.0 route files still selected those references at API startup. A file replacement on one replica could diverge from other replicas, lacked authenticated administrator intent, and provided no immutable activation/revocation history or operational projection. Provider requests must never select secret authority, and PostgreSQL must never receive webhook secret values, hashes, signatures, payloads, Vault paths, tokens, or provider responses.

## Decision

Add schema 1.0.0 activation and revocation operations under organization-administrator authentication. Each request binds one governed integration, a globally tenant-unique request ID, and `expected_current_version`. Activations contain one opaque reference, a separate opaque version label, an expiry, and a requested prior-overlap duration of at most 24 hours. Server UTC becomes the activation time. Initial or post-revocation activation requires expected version zero/current and no overlap; rotation of a still-valid active version requires positive bounded overlap. Historical reference or version reuse is rejected to prevent rollback. Revocation is immediate and uses one closed reason code.

Migration 023 stores an append-only event per contiguous tenant/integration governance version. It retains request and event SHA3-384 digests, the exact active/previous opaque reference metadata, fixed state/reason, actor and UTC chronology. Forced RLS and `SELECT`/`INSERT`-only runtime grants prohibit mutation. Accepted operations append existing immutable audit rows with fixed fields and no reference or provider material. A bounded administrator status projection exposes state, governance/version chronology, runtime availability and 24-hour activation/revocation counts without opaque references.

The hosted GitHub adapter no longer accepts secret references from schema-3.0.0 route configuration. For every delivery it asks the PostgreSQL `WebhookSecretReferenceAuthority` for the latest tenant/integration event. Missing, future, expired, revoked, malformed or unavailable state becomes the existing generic `ErrWebhookSecretUnavailable` before observation intake. The explicit static-reference constructor remains only for cloud-free evaluation and focused adapter tests.

Two advisory transaction locks serialize the tenant request ID and integration. Expected-version compare-and-append prevents lost administrative intent: exact concurrent replays converge on one immutable record, while competing requests based on the same prior version produce one success and one closed conflict. Every API replica reads the same committed latest event; no in-process cache or restart is required.

## Consequences

- Organization administrators can activate, rotate, inspect and immediately revoke webhook reference authority through authenticated routes.
- Route/provider content cannot select active or previous versions.
- PostgreSQL coordinates replicas without adding Redis or another authority store.
- Exact replays are idempotent, changed replays conflict, historical rollback is denied, and old overlap expires deterministically.
- A database outage or corrupted/revoked/expired state closes webhook intake instead of falling back to static or development authority.
- GitHub discovery configuration schema 3.0.0 is intentionally incompatible with schema 2.0.0; operators must remove `secret_references` and register the initial activation before enabling ingress.
- Local PostgreSQL and synthetic HMAC tests do not qualify real Vault policy, GitHub delivery, production identity, HA, audit retention or incident operations.

## Rejected alternatives

- Store webhook secret values, HMACs, secret hashes, Vault paths or provider responses in PostgreSQL.
- Keep active reference authority in per-replica files or caches.
- Allow blind last-write-wins rotations without expected-version comparison.
- Reuse an old reference/version after revocation or a later rotation.
- Accept arbitrary revocation text or an unbounded historical verification list.
- Fall back to schema 2.0.0 static references, `development_file`, or latest/unversioned Vault reads.
