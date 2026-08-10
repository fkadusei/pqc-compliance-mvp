# ADR 0028: PostgreSQL tenant and job transaction boundary

**Status:** Accepted
**Date:** 2026-08-10

## Context

The local SQLite history is intentionally single-process and cannot coordinate web requests, concurrent runners, tenant isolation, job leases, or atomic remote-result acceptance. The signed-result validator added in v0.22 is pure logic: without a database transaction, two requests could both observe a running job or an active lease and race to publish terminal state.

## Decision

Use PostgreSQL as the first hosted system of record and initial job queue. Keep one organization-scoped logical schema in every deployment profile, including a single-customer on-premises installation. Carry `organization_id` through composite keys and foreign keys and force row-level security on every hosted business table. Each runtime transaction sets a transaction-local organization context derived by the future authenticated API.

Use a separate administrative migration identity and restricted runtime identity. Migrations are embedded, ordered, advisory-lock serialized, checksummed, and immutable once recorded. Runtime grants are explicit; newly created tables do not automatically become application accessible.

Lease the oldest eligible job with `FOR UPDATE SKIP LOCKED`, require a compatible runner with an active registered public key, permit one active lease per job, increment attempts, and guard job/lease transitions with versions. On result submission, lock and reload authoritative state and atomically store the complete signed submission, immutable envelope/report, unique idempotency receipt, closed lease, terminal job transition, and audit event. An API may report acceptance only after commit.

Keep PostgreSQL access behind repository interfaces. The local CLI and SQLite adapter remain unchanged. Docker Compose is a development/evaluation profile, not the production topology.

## Consequences

The database now enforces tenant relationship integrity and serializes the races that a pure validator cannot address. PostgreSQL provides a sufficient initial queue without introducing Redis, Kafka, or a separate broker. Exact delivery retries remain safe because the receipt is durable and unique.

Row-level security is defense in depth, not authentication: a compromised runtime process can set its own session parameters. The API must bind organization context to authenticated OIDC/workload claims, protect the database credential, use bounded pools, and test tenant isolation. Serializable conflicts are retriable at the request boundary. Production still requires TLS, backups, HA/capacity planning, secrets management, observability, and controlled migrations.

## Alternatives considered

- **Extend SQLite into the web service:** unsuitable for concurrent distributed runners, tenant isolation, and HA.
- **One database or schema per customer immediately:** increases migration and operational drift and does not remove the need for authorization; dedicated deployments can still use a dedicated PostgreSQL instance.
- **Introduce a broker first:** adds infrastructure before leasing throughput proves PostgreSQL insufficient.
- **Validate outside a transaction and write later:** leaves terminal-state, lease, and idempotency races unresolved.
- **Rely only on row-level security:** does not authenticate users or constrain a compromised application process.
