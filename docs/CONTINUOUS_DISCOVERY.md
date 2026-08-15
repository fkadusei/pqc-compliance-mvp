# Continuous discovery foundation

PQCScan now has a cloud-free reference boundary for authenticated repository observations. This is the first continuous-discovery slice; it does not yet expose a production HTTP route, write PostgreSQL, or create scan jobs.

## Data flow

1. A provider adapter receives a bounded delivery containing an opaque delivery ID, a provider signature, and a strict repository event body.
2. An injected `DeliveryAuthenticator` verifies the delivery and returns the authoritative organization and integration IDs. The event body cannot claim either value.
3. `Intake` parses the strict event, rejects unknown fields, validates a full repository ref and lowercase immutable commit, applies a bounded future-skew check, and constructs a tenant-bound `Observation`.
4. `Processor` computes SHA3-384 observation and state digests, applies replay and chronology rules atomically under its in-memory lock, and returns `NEW`, `CHANGED`, or `UNCHANGED`.
5. A later durable control-plane adapter will persist the same decision with a transactional scan-intent outbox. It must not create a scan before the observation and intent are committed together.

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

## Production requirements still open

- Provider-specific signature verification and installation/repository mapping.
- An authenticated, rate-limited HTTP intake with fixed response vocabulary.
- PostgreSQL forced-RLS observation, delivery, lifecycle, and transactional scan-intent storage.
- Backpressure, retry, dead-letter handling, retention, and immutable audit correlation.
- Governed scheduling and deterministic `STALE`, `MISSING`, and `RETIRED` transitions.
- Exact asset/target authorization before persistence and job creation.
- Risk-based frequency, duplicate job suppression, and policy/ruleset selection.
- Deployment, certificate, KMS/HSM, container, Kubernetes, CI/CD, CMDB, and signed-external-observation adapters.

Provider observations are discovery metadata, not scan findings. They cannot produce GREEN, alter policy, trigger unrestricted network discovery, or authorize private-key collection.
