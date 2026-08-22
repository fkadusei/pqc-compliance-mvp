# PostgreSQL high-availability qualification

## Status and scope

This future runbook qualifies PostgreSQL durability, failover, tenant isolation, migration, backup/restore and performance for one exact managed or self-hosted profile. The current Docker-local single-node stop/start result is prerequisite evidence, not HA or production qualification.

Follow the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and use the [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Prerequisites

- Approved PostgreSQL version, HA topology, regions/zones, storage, connection endpoint/proxy and documented RPO/RTO.
- Separate migration administrator and restricted application roles; forced RLS and grants reviewed from the exact schema.
- Approved TLS trust and workload authentication, credential rotation, encryption-at-rest and backup custody.
- PITR/backup retention, restore target and failover/rollback procedures.
- Production-representative data volume with synthetic evidence only.
- Monitoring for availability, replication lag, connections, transactions, locks, storage, backup and RLS/audit failures.

Never use production data in qualification and never record database passwords, connection strings containing credentials, scan evidence bodies or private-key material.

## Qualification procedure

1. Record engine/provider/version, topology, parameter groups, extensions, TLS settings, storage, backup, retention, maintenance, connection and immutable IaC identifiers.
2. Run migrations and integration gates against a disposable database built from the exact release:

   ```bash
   make postgres-migrate
   make postgres-test
   ```

3. Apply migrations with the administrative role, verify checksums and then prove the application role cannot execute DDL, bypass RLS, change organization context or access cross-tenant rows.
4. Run authenticated API, controller, collector and broker lifecycles against the production-representative endpoint. Confirm jobs, leases, idempotency, replay conflicts, result acceptance, discovery dispatch, lifecycle and audit semantics.
5. Measure baseline and target load for latency, transactions, connections, locks, storage growth, vacuum behavior and replication lag.

## Mandatory denial and integrity tests

- missing organization context, wrong tenant, wrong role and attempted RLS bypass;
- direct mutation of immutable records, accepted results, audit rows, observations, intents and closed outcomes;
- duplicate/replayed idempotency key with changed content and concurrent lease/dispatch races;
- expired/revoked database identity, untrusted TLS, wrong endpoint/server identity and plaintext connection;
- application-role migration, role creation, extension, schema ownership and destructive operations;
- corrupted/partial backup, wrong restore target and incompatible migration ordering.

## Failover, backup and upgrade

- Force primary failure during idle traffic and each critical in-flight transaction class. Verify client recovery, transaction atomicity, exactly-once acceptance where promised and no authority duplication.
- Exercise planned switchover, unplanned failover, zone loss, network partition, replica lag and connection-pool exhaustion.
- Restore the full database and a point-in-time target into an isolated environment. Compare schema/migration checksums and deterministic record counts/digests without exporting restricted evidence.
- Rotate database credentials/certificates without broadening role authority or requiring unsafe application restart.
- Perform supported minor and major upgrade rehearsal, migration rollback/forward recovery and application-version compatibility checks.
- Measure achieved RPO/RTO and compare with approved objectives.

## Pass criteria

The exact database profile passes only when forced RLS and least privilege hold, integrity/concurrency cases pass, failover and restore meet RPO/RTO, upgrade/rollback procedures succeed, capacity objectives are met, and database/application/audit events correlate. Single-node recovery or a provider SLA alone is insufficient.
