# Continuous discovery foundation

PQCScan now has a cloud-free reference boundary, strict GitHub HMAC HTTP intake, PostgreSQL-coordinated tenant/integration admission, authenticated append-only webhook-secret reference governance with bounded overlap/emergency revocation, a concrete certificate-authenticated Vault KV v2 resolver, durable PostgreSQL observations/intents, a governed dispatcher, bounded immutable retry/dead-letter recovery, an administrator-governed scheduled visibility lifecycle, a separately authenticated supervised controller, and an authenticated GitHub repository/ref collector runner. Migrations 017 through 023 preserve tenant isolation, source provenance, immutable run authority, closed coverage, secret-free distributed rate state, and request-time cross-replica secret reference authority. Controller, collector, and broker packaging plus the broker peer boundary are built and render-qualified. Live Vault/GitHub qualification, approved live issuance, non-exportable App custody, authenticated telemetry/recovery, controller production qualification, and broader collectors remain open.

## Data flow

1. A provider adapter receives a bounded delivery containing an opaque delivery ID, a provider signature, and a strict repository event body.
2. An injected `DeliveryAuthenticator` verifies the delivery and returns the authoritative organization and integration IDs. The event body cannot claim either value.
3. `Intake` parses the strict event, rejects unknown fields, validates a full repository ref and lowercase immutable commit, applies a bounded future-skew check, and constructs a tenant-bound `Observation`.
4. The pure reconciler computes SHA3-384 observation and state digests and returns `NEW`, `CHANGED`, or `UNCHANGED`. The bounded `Processor` applies it under an in-memory lock for cloud-free tests.
5. The PostgreSQL adapter obtains delivery and governed-asset serialization, verifies exact replay and chronology, and atomically inserts the immutable forced-RLS observation plus one immutable `PENDING` scan intent for `NEW` or `CHANGED`.
6. The dispatcher reloads the observation plus the latest append-only asset dispatch configuration, current owner snapshot, exact repository mapping, active compatible policy, ruleset, evidence, and execution mode under tenant RLS.
7. Unexpected infrastructure failure appends only a fixed-code attempt. Deterministic capped backoff controls eligibility, and exhaustion closes the intent as `DEAD_LETTERED` without persisting the raw error.
8. In the same transaction it inserts exactly one immutable deterministic `ScanJob` and `JOB_CREATED` outcome, or one fixed-code `REJECTED` outcome. A SHA3-384 execution identity suppresses duplicate jobs for repeated asset state and authority.
9. An administrator appends an exact integration/scope cadence and ordered stale/missing thresholds for one governed repository asset. The integration must already match governed dispatch authority.
10. Server-time reconciliation appends only a changed `AWAITING`, `CURRENT`, `STALE`, or `MISSING` visibility event. A new verified observation recovers stale or missing visibility.
11. `RETIRED` requires a unique authenticated administrator request and closed reason. It blocks new observations and pre-retirement pending dispatch; elapsed time and provider input cannot retire or reactivate an asset.
12. An organization-bound controller requests one server-time transition at a time through its workload-only route. Multiple replicas rely on the existing serializable transaction; controller configuration cannot choose target, policy, credentials, retirement, or tenant authority.
13. A distinct authenticated collector requests work with `{}`. The control plane selects one due target from administrator lifecycle and dispatch governance and stores a five-minute immutable authority binding organization, collector, integration, scope, run, asset, repository, and full ref.
14. The isolated credential broker independently redeems that exact active run before a mapped GitHub App issuer requests one repository with `contents:read`. The supervised collector performs one bounded read-only ref lookup and rejects redirects, repository/ref substitution, duplicate JSON keys, oversized responses, and secret-bearing provider errors.
15. The collector uploads one normalized `repository-collector` observation through its workload-only route. The PostgreSQL intake transaction revalidates exact active authority, preserves distinct provenance, and emits ordinary deterministic intent behavior.
16. The collector closes immutable `COMPLETE` or fixed-code `FAILED` coverage. Completed or expired runs cannot obtain credentials or add observations; raw provider errors and credentials are never persisted.

The event carries only an event ID, governed asset ID, operator-mapped repository ID, full ref, immutable commit, and observation time. Clone URLs, credentials, provider headers, source payloads, code, cryptographic evidence, owner data, tenant identity, and integration identity are not accepted.

## Deterministic lifecycle

- The first accepted observation for a tenant asset is `NEW`.
- A later observation with the same repository/ref/commit state is `UNCHANGED`.
- A later observation with a different repository/ref/commit state is `CHANGED`.
- An exact retry of the same tenant/integration/delivery and normalized content returns the original record with `replay: true`.
- Reusing a delivery ID with changed content is a conflict.
- An older observation is rejected as out of order.
- Two observations at the same timestamp with different state are rejected as ambiguous.

The separate expected-evidence lifecycle is deterministic:

- A configured asset with no first observation is `AWAITING` during its administrator-defined grace window.
- A recent verified observation is `CURRENT`.
- At the exact stale threshold it becomes `STALE`.
- At the later exact missing threshold it becomes `MISSING`, meaning expected evidence is absent—not that the asset was deleted.
- A new verified observation restores `CURRENT` after `STALE` or `MISSING`.
- Only an explicit authenticated administrator request can create terminal `RETIRED`.

These states do not change cryptographic findings or policy. AWAITING, STALE, MISSING, failed, partial, or unknown visibility cannot become GREEN.

## Local simulation

The in-memory `Processor` is bounded and intended only for unit tests and local demonstrations. It fails closed when full and never evicts replay history silently. Tests use a fake authenticator to simulate a verified repository webhook without a GitHub account, cloud service, listening socket, or credential.

Run:

```bash
make test-discovery
```

## Docker-local durable test

The PostgreSQL integration tests apply migrations 015–025. The qualified path proves exact replay, chronology, intent creation, governed dispatch, recovery, dead letter, immutable audit, and default-deny RLS. The lifecycle test adds contiguous schedule versions, exact replay/conflict, threshold boundaries, missing-to-current recovery, terminal retirement, historical delivery replay, new-delivery refusal, pre-retirement pending-intent rejection, immutable runtime grants, and tenant default-deny reads. Migration 019 adds distinct collector provenance; migration 020 adds exact immutable authority and closed coverage; migration 021 adds immutable administrator recovery records plus identifier-free telemetry and exact-run inspection; migration 022 adds the secret-free tenant/integration distributed rate row with forced RLS and bounded runtime mutation; migration 023 adds append-only active/revoked reference events, expected-version concurrency closure, rollback denial, secret-free audit/status, and cross-replica HMAC authority; migration 024 adds the worker credential revocation ledger and migration 025 adds the collector ledger, each with repository quarantine and broker-owned cleanup confirmation.

```bash
make postgres-migrate
make postgres-test
```

The runtime role can only `SELECT` and `INSERT` observations/intents. It cannot update or delete them. Only normalized observation metadata is stored; the provider body, signature, headers, credentials, clone URL, source code, findings, and private keys are absent.

## Requirements still open

- Production qualification of controller issuer/enrollment, signed packaging, authenticated telemetry, multi-replica HA, upgrade, database-failover, and recovery.
- The encrypted broker-custody-versus-expiry decision, approved released workload issuance, authenticated telemetry, HA, broader GitHub denial/rotation/egress, and production custody approval. Secret-free collector crash uncertainty is ledger-backed, locally qualified and exercised against the exact evaluation profile; active revocation after every token-bearing process loses memory remains impossible without separately approved custody.
- Additional organization-approved collector implementations and risk-based frequency defaults.
- Live Vault/GitHub denial, rotation, HA, egress, recovery and external audit evidence over the built authenticated governance and concrete custody path. No fallback exists.
- Deployment, certificate, KMS/HSM, container, Kubernetes, CI/CD, CMDB, and signed-external-observation adapters.

Provider observations are discovery metadata, not scan findings. They cannot produce GREEN, alter policy, trigger unrestricted network discovery, or authorize private-key collection.
