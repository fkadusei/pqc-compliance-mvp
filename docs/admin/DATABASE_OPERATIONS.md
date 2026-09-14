# Database operations

Migrations 084-085 add `web_session_token_custody` and its reconciliation index. It contains only organization/plane/origin/provider/session-digest authority, token type/sorted scopes/expiry, opaque PQCScan and external references, lifecycle timestamps and fixed closure codes. Token bodies are forbidden. The table is forced-RLS; application credentials can insert/read and update lifecycle columns only, never mutate authority or delete history. Monitor aggregate READY-not-bound, CLEANUP_REQUIRED and active-count signals without selecting references or digests; READY older than 30 seconds is abandoned. Before organization deletion or closed-row retention, stop login, reconcile external material and confirm no active session depends on it. A database backup cannot recover external token material and must not be described as a complete identity recovery.

Migrations 082-083 add `web_authentication_intents`, which contains only safe one-use login metadata and an opaque external-custody reference. It is forced-RLS, tenant/plane scoped, lifecycle-update-only for the application and application-no-delete. Apply both migrations together; 083 is an additive correction and 082's recorded checksum must not be edited. Monitor non-closed rows and reconciliation failures without selecting or logging digest/reference values. Before controlled organization deletion, stop login admission and verify the external intent-custody reconciler has deleted or confirmed absent all material; database cascade alone cannot clean an external custody provider. Closed-row retention policy remains a D4/B4E operational decision.

Migrations 080-081 add forced-RLS provider ingress windows, immutable provider-history retention receipts and additive retention-comment clarification without editing applied migration 080. Runtime application credentials can update only current rate windows and cannot delete provider history or write retention receipts. A database operator may run `pqcscan-db retain-provider-history --organization-id ID --request-id UNIQUE_ID`; the defaults retain expired confirmation/test coordination for 30 days and expired proposals for 400 days, deleting at most 1,000 rows from each class. Use organization-approved values, pause for legal hold, and repeat with a new request ID only when another batch is required. Current provider policies, minimized provider test facts and immutable audit events are not deleted.

The combined provider-browser lab in ADR 0179 uses a fresh database owned by its launcher. It applies existing migrations, verifies normalized tests/completion receipts and checks canaries, then removes the disposable container. It does not reset the regular development database. See [the lab guide](../LOCAL_PROVIDER_TEST_LAB.md).

Migration 070 adds provider-test completion time and an algorithm-labelled digest of the original verified proof. It stores no raw code/token/intent. Completion is immutable and a deferred constraint requires the matching normalized test plus consumed browser confirmation receipt in the same transaction. Partial completion is rejected. Existing proof authentication time/expiry do not extend during save retries.

Migration 069 adds `web_provider_test_attempts` with session/command/state digests, exact candidate identity, five-minute expiry and one-use claim timestamp. It stores no login code, verifier, cookie, token or proof body. Application permissions allow only SELECT/INSERT and claim-column UPDATE; forced RLS applies. Claims and immutable binding fields cannot reopen/change. ADR 0198 supplies the bounded administrative retention path; it is not an application delete API.

Migration 068 classifies legacy provider trust/custody values through generated `reference_status`. To inventory quarantine, select only organization ID, provider ID and `reference_status`; never select, export or log the reference columns. Runtime APIs hide `QUARANTINED`, and the NOT VALID constraint blocks new/updated quarantine. Before production constraint validation, use an approved backup-protected retirement/re-registration runbook; do not rewrite an immutable candidate configuration or its digest in place.

Migration 065 has one reviewed upgrade amendment for existing external rollback targets. [ADR 0172](../adr/0172-provider-migration-065-backfill.md) pins the exact original/amended checksums: successful historical installations retain their recorded checksum, while pre-065 databases execute the corrected backfill. Do not edit migration history or reset a database to bypass a checksum error. The regression creates and removes a separate disposable database and therefore needs local test `CREATEDB` permission; ordinary application credentials do not.

- **Audience:** database administrators, platform operators, installers, and developers
- **Applies to:** source `0.100.0`
- **Status:** PostgreSQL control-plane foundation built and locally qualified; production HA remains unqualified
- **Last reviewed:** 2026-09-04

## Which database does PQCScan use?

PQCScan has two intentionally separate persistence modes:

| Store | Purpose | Deployment status |
|---|---|---|
| SQLite | Optional local CLI scan history and comparisons | Built local feature; not the hosted control plane |
| PostgreSQL | Hosted system of record, tenant governance, job queue, evidence, audit, identity/session metadata, and control-plane state | Foundation built and locally qualified against disposable PostgreSQL 17 |

The browser, collectors, and scanner workers never connect directly to PostgreSQL. They use authenticated application APIs. PostgreSQL remains the first hosted system of record and job queue; adding another database or queue requires demonstrated need and an ADR.

## PostgreSQL security architecture

- Administrative and application runtime roles are separate.
- Checksummed embedded migrations run only with the administrative DSN.
- The runtime role receives narrowly scoped grants.
- Organization tables use organization-bearing keys and forced Row-Level Security (RLS).
- Application transactions establish authenticated tenant and actor context before data access.
- Unknown or absent tenant context fails closed.
- Immutable records, replay identities, chronology, and idempotency are enforced in storage as well as application code.

See [PostgreSQL development](../POSTGRES_DEVELOPMENT.md), [ADR 0028](../adr/0028-postgresql-control-plane-transactions.md), and the PostgreSQL [Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) documentation.

## Local evaluation workflow

Use the repository’s loopback-only Compose profile and private `.env` values. It is designed for disposable development and integration testing, not production. The complete commands and DSN construction are maintained in [PostgreSQL development](../POSTGRES_DEVELOPMENT.md).

The migration command requires `PQC_POSTGRES_ADMIN_DSN`. Integration tests also require separate administrative and restricted application test DSNs. Do not point migration or integration-test commands at production.

## Production responsibilities

A production PostgreSQL owner must define and qualify:

1. **Topology:** approved managed service or self-managed HA architecture, supported version, regional placement, and capacity.
2. **Network:** private connectivity, exact service identity, TLS certificate validation, firewall policy, and no public database access.
3. **Identity:** separate migration and runtime principals, short-lived/workload credentials where available, least privileges, and rotation.
4. **Availability:** synchronous/asynchronous replication choice, failover objective, connection-pool behavior, and application retry bounds.
5. **Protection:** encrypted storage and backups, key custody, retention, legal hold, and deletion policy.
6. **Recovery:** tested backup, Point-in-Time Recovery (PITR), region/site recovery, migration rollback/forward recovery, and documented RPO/RTO.
7. **Operations:** vacuum/analyze, statistics, index health, connection ceilings, disk/WAL growth, slow-query monitoring, and alert ownership.
8. **Audit:** administrative access, migration execution, role/grant changes, backup/restore, and security-event correlation.
9. **Upgrade:** supported source/target versions, extension/driver compatibility, rehearsed rollback, and retained evidence.

Authoritative PostgreSQL references include [Backup and Restore](https://www.postgresql.org/docs/current/backup.html), [Continuous Archiving and PITR](https://www.postgresql.org/docs/current/continuous-archiving.html), [Warm Standby](https://www.postgresql.org/docs/current/warm-standby.html), [TLS](https://www.postgresql.org/docs/current/ssl-tcp.html), and [Routine Vacuuming](https://www.postgresql.org/docs/current/routine-vacuuming.html).

## Migration policy

- Migrations are append-only, ordered, and checksum-verified.
- Never edit a migration already applied to a shared environment.
- Review locks, table rewrites, index build behavior, data volume, and runtime compatibility before execution.
- Deploy backward-compatible application changes before irreversible cleanup.
- Preserve forced RLS, organization-bearing keys, immutable records, and grants.
- Record the exact source version, migration set, execution identity, start/end time, result, and rollback/forward-recovery decision.

`pqcscan-db migrate` reports whether migrations are current. A successful local migration proves schema compatibility in that environment; it does not qualify production scale, HA, backup, or failover.

### Identity-provider persistence in source 0.100.0

Migrations 059-063 add typed, organization-scoped tables for inactive OIDC/SAML candidates, minimized identity tests, optional policy-evidence references and exact request receipts. Migration 064 adds one plane binding and immutable enable/rollback transitions. They use forced RLS and narrowly scoped application grants. Provider credentials, passwords, tokens, assertions and private keys have no columns. Candidate configuration and history are immutable to the application; only matching tested-provider and transition transactions may change lifecycle state. Direct unreceipted activation is denied.

Migration 059 is intentionally retained after local application exposed a PostgreSQL regular-expression portability limit. Forward migration 060 replaces the affected constraints. Migrations 061-063 add controlled database-administrator cleanup, strict JSON string/canonicalization checks, test-transition restrictions and deferred receipt/audit atomicity. Never squash or edit these applied migrations. Back up and restore all four provider tables together with `audit_events`, identity accounts/groups and future access-plane bindings/session revocations.

## Backup and restore

Backups must be encrypted, access-controlled, monitored, restore-tested, and retained according to customer policy. A backup is not valid evidence of recoverability until a restore test proves application-level tenant isolation, migration checksums, immutable history, identity/session invalidation expectations, and audit continuity.

Do not place database dumps in the repository. Dumps can contain customer findings, owner personal data, immutable provider subjects, provider/custody references, audit data, and password-verifier material. Handle them as restricted production data even though private-key bodies are prohibited from PQCScan.

Use [PostgreSQL HA qualification](../qualification/POSTGRES_HA_QUALIFICATION.md) for production-representative evidence. The current local stop/start test is not a failover or disaster-recovery qualification.

## Monitoring and failure behavior

Monitor availability, connections, transaction latency, deadlocks, serialization retries, replication lag, WAL/disk growth, backup freshness, restore-test age, long transactions, vacuum health, and migration drift. Application liveness may stay available while database-backed readiness fails. Dependent workloads must remain supervised, retry within bounds, and recover without changing tenant or authority.

Raw SQL errors and DSNs must not reach browsers, reports, or general audit fields. Expose fixed safe classifications and retain sensitive diagnostics only in protected operator systems.

## SQLite safety

SQLite history is opt-in. Database, WAL, and shared-memory files use private permissions and contain the same findings/evidence as reports plus owner metadata. Keep them outside source control, back them up only under an approved policy, and apply deliberate retention. SQLite does not provide hosted tenant isolation, RLS, distributed jobs, or production control-plane HA.
