# Continuous discovery foundation

PQCScan now has a cloud-free reference boundary, strict GitHub HMAC HTTP intake, durable PostgreSQL observations/intents, a governed dispatcher, and bounded immutable retry/dead-letter recovery. Migration 017 and the complete Docker-local lifecycle pass. Provider production secret custody, distributed rate enforcement, and later lifecycle scheduling remain open.

## Data flow

1. A provider adapter receives a bounded delivery containing an opaque delivery ID, a provider signature, and a strict repository event body.
2. An injected `DeliveryAuthenticator` verifies the delivery and returns the authoritative organization and integration IDs. The event body cannot claim either value.
3. `Intake` parses the strict event, rejects unknown fields, validates a full repository ref and lowercase immutable commit, applies a bounded future-skew check, and constructs a tenant-bound `Observation`.
4. The pure reconciler computes SHA3-384 observation and state digests and returns `NEW`, `CHANGED`, or `UNCHANGED`. The bounded `Processor` applies it under an in-memory lock for cloud-free tests.
5. The PostgreSQL adapter obtains delivery and governed-asset serialization, verifies exact replay and chronology, and atomically inserts the immutable forced-RLS observation plus one immutable `PENDING` scan intent for `NEW` or `CHANGED`.
6. The dispatcher reloads the observation plus the latest append-only asset dispatch configuration, current owner snapshot, exact repository mapping, active compatible policy, ruleset, evidence, and execution mode under tenant RLS.
7. Unexpected infrastructure failure appends only a fixed-code attempt. Deterministic capped backoff controls eligibility, and exhaustion closes the intent as `DEAD_LETTERED` without persisting the raw error.
8. In the same transaction it inserts exactly one immutable deterministic `ScanJob` and `JOB_CREATED` outcome, or one fixed-code `REJECTED` outcome. A SHA3-384 execution identity suppresses duplicate jobs for repeated asset state and authority.

The event carries only an event ID, governed asset ID, operator-mapped repository ID, full ref, immutable commit, and observation time. Clone URLs, credentials, provider headers, source payloads, code, cryptographic evidence, owner data, tenant identity, and integration identity are not accepted.

## Deterministic lifecycle

- The first accepted observation for a tenant asset is `NEW`.
- A later observation with the same repository/ref/commit state is `UNCHANGED`.
- A later observation with a different repository/ref/commit state is `CHANGED`.
- An exact retry of the same tenant/integration/delivery and normalized content returns the original record with `replay: true`.
- Reusing a delivery ID with changed content is a conflict.
- An older observation is rejected as out of order.
- Two observations at the same timestamp with different state are rejected as ambiguous.

`STALE`, `MISSING`, and `RETIRED` require scheduler time windows and durable reconciliation state; they are intentionally not claimed by this slice.

## Local simulation

The in-memory `Processor` is bounded and intended only for unit tests and local demonstrations. It fails closed when full and never evicts replay history silently. Tests use a fake authenticator to simulate a verified repository webhook without a GitHub account, cloud service, listening socket, or credential.

Run:

```bash
make test-discovery
```

## Docker-local durable test

The PostgreSQL integration tests apply migrations 015–017 and prove exact replay, changed-replay rejection, chronology rejection, one-writer delivery behavior, intent creation only for `NEW`/`CHANGED`, governed policy/owner/target resolution, exactly-once jobs, duplicate suppression, fixed rejection, concurrent dispatch, automatic recovery, scheduled retry eligibility, bounded dead letter, immutable audit, and default-deny RLS. The complete Docker-local lifecycle passed on 2026-08-15.

```bash
make postgres-migrate
make postgres-test
```

The runtime role can only `SELECT` and `INSERT` observations/intents. It cannot update or delete them. Only normalized observation metadata is stored; the provider body, signature, headers, credentials, clone URL, source code, findings, and private keys are absent.

## Requirements still open

- Governed scheduling and deterministic `STALE`, `MISSING`, and `RETIRED` transitions.
- Organization-approved collection scopes, freshness authority, risk-based frequency, and explicit retirement authorization.
- Production distributed rate enforcement, webhook secret custody/rotation, authenticated metrics, retention, and audit correlation.
- Deployment, certificate, KMS/HSM, container, Kubernetes, CI/CD, CMDB, and signed-external-observation adapters.

Provider observations are discovery metadata, not scan findings. They cannot produce GREEN, alter policy, trigger unrestricted network discovery, or authorize private-key collection.
