# ADR 0066: Distributed ingress rate authority and webhook secret rotation

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

ADR 0060 authenticated GitHub webhook intake before applying a process-local tenant/integration quota and loaded an inline secret from one private evaluation file. Multiple API replicas could each admit the full quota, while copying secret material into route configuration made custody replacement and bounded rotation ambiguous. Provider input must not select tenant, integration, secret, or rate authority.

## Decision

Introduce two provider-neutral contracts. `RateAuthority` receives only the authenticated organization/integration identity, server UTC time, and operator bounds. The hosted API requires the PostgreSQL implementation: one forced-RLS row per organization/integration is atomically advanced under the restricted runtime role, coordinating every replica without storing request bodies, signatures, repositories, assets, credentials, or secrets. Clock rollback and storage failure fail closed. An explicitly constructed in-memory implementation remains evaluation-only.

`WebhookSecretResolver` resolves one opaque operator-owned reference at verification time and returns a fresh bounded secret copy that is immediately zeroed. GitHub route configuration schema 2.0.0 stores one active reference and at most one previous reference, each with an explicit version and UTC validity interval. The previous reference must overlap the active reference for no more than 24 hours and expire first. Verification tries only currently valid references, rejects expired versions, and converts resolution or malformed-material failures to one closed unavailable classification. Inline webhook secrets in route configuration are no longer accepted.

The only concrete resolver in this slice is named `development_file`, requires an explicit adapter selection and a separate private bounded non-symlink file, and is evaluation-only. There is no fallback from a configured secure provider to this adapter. A production managed or on-premises resolver, authenticated rotation administration, revocation telemetry, audit correlation, and live GitHub qualification remain separate work.

## Consequences

- Authenticated quota is tenant/integration scoped and shared across API replicas.
- Invalid traffic still cannot consume tenant quota because HMAC authentication precedes admission.
- PostgreSQL stores bounded mutable operational counters but no provider or secret material.
- Rotation is deterministic and bounded; an expired previous secret cannot authenticate a delivery.
- Missing custody or rate authority returns a generic unavailable response and creates no observation.
- This slice is locally qualified, not production-qualified secret custody.

## Rejected alternatives

- Keeping one independent in-memory quota per API replica.
- Storing webhook secret values, hashes, signatures, or payloads in PostgreSQL.
- Accepting an unbounded list of historical secrets or attempting every provider version.
- Falling back automatically to an inline or development secret when external custody fails.
- Adding Redis or another coordination service before PostgreSQL proves insufficient.
