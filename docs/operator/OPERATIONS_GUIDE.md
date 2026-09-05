# PQCScan operator guide

Migration 065 now supports the reviewed historical rollback data shape without resetting database history. See [database upgrade guidance](../admin/DATABASE_OPERATIONS.md) and ADR 0172. Existing successful migration checksums are retained; unexpected mismatches still require investigation. This does not enable provider write routes.

Provider write handlers are built as an isolated no-listener composition; they are not enabled in the existing manual dashboard. See the [workflow and operating limits](../PROVIDER_BROWSER_WORKFLOW.md). Migrations 066/067 add digest-only confirmations and bounded safe receipts. Production requires approved source adapters, retention, private listener/gateway and rate/deadline qualification. Forwarded identity is rejected; there is no evaluation fallback.

A mismatched local provider binding now fails closed instead of selecting another version. Investigate configuration/binding consistency rather than bypassing authorization. No listener, login configuration or cloud resource was changed by this hardening; external-provider failure does not restore local administration.

- **Audience:** service operators, SREs, platform engineers, incident responders, and support engineers
- **Applies to:** source `0.100.0`
- **Status:** Built guide; production operations remain profile-specific and require qualification
- **Last reviewed:** 2026-09-04

## Operating model

PQCScan separates the control plane from read-only execution workloads. The hosted topology may include the API, web BFF, PostgreSQL, discovery controller, repository collector, collector credential broker, scanner worker, worker credential broker, enrollment projector, external identity provider/broker, PKI, KMS/HSM/Vault, and customer gateway.

Each process has a narrow role. Do not combine identities or broaden network access merely to simplify operations. See the visual [production architecture](../PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) and [Deployment architecture](../DEPLOYMENT_ARCHITECTURE.md).

## Service ownership map

| Component | Primary responsibility | Detailed guide |
|---|---|---|
| API/control plane | Authenticated governance, jobs, evidence acceptance, audit | [Control-plane API](../CONTROL_PLANE_API.md) |
| Web BFF/static UI | Browser session boundary and bounded dashboard/admin routes | [Local web dashboard](../LOCAL_WEB_DASHBOARD.md), [frontend architecture](../PQCSCAN_FRONTEND_ARCHITECTURE.html) |
| PostgreSQL | System of record, RLS, job queue, identity/session metadata | [Database operations](../admin/DATABASE_OPERATIONS.md) |
| Discovery controller | Scheduled visibility transitions | [Controller operations](../DISCOVERY_CONTROLLER_OPERATIONS.md) |
| Collector | Read-only repository discovery and normalized observation | [Collector operations](../COLLECTOR_OPERATIONS.md) |
| Worker | Bounded source acquisition, deterministic scan, signing, upload | [Worker operations](../WORKER_OPERATIONS.md) |
| Credential brokers | Narrow short-lived provider credential issuance/revocation | [Credential broker operations](../CREDENTIAL_BROKER_OPERATIONS.md) |
| Enrollment projector | Public workload enrollment/trust projection | [Workload identity operations](../WORKLOAD_IDENTITY_OPERATIONS.md) |
| KMS/HSM/Vault/PKI | External non-exportable custody and identity issuance | [Key management and KMS](../admin/KEY_MANAGEMENT_AND_KMS.md) |

## Health model

Use separate signals:

- **Liveness:** the process is supervised and able to respond.
- **Readiness:** required dependencies and current authority permit useful work.
- **Business freshness:** workers, collectors, scans, discovery, and evidence are current enough for policy.
- **Security audit:** authenticated operations and denials are durably attributable.
- **Diagnostics/telemetry:** configurable operational detail, separate from mandatory audit.

A live but unready process is valid during dependency outages. Do not restart-loop services simply because PostgreSQL, a broker, or an external provider is temporarily unavailable. Preserve bounded retry/backoff, closed readiness, and operator-visible recovery.

## Identity-provider lifecycle operations

Source 0.100.0 adds a no-listener private read handler. It introduces no port or deployment process. Future deployment must register it only on the private administration listener; public-route exposure is an incident.

Current persistence audit actions are `identity_provider.candidate_created`, `identity_provider.test_recorded`, and `identity_provider.policy_evidence_recorded`; they contain safe identifiers and versions, not raw tokens or assertions. A provider test failure must leave the existing provider and routes unchanged. PostgreSQL or provider outage must close the affected operation without selecting a fallback provider. Future activation must update one access-plane binding, revoke incompatible sessions, and write audit atomically; partial success is an incident. Back up and restore provider metadata, public trust, opaque custody references, tests, policy evidence, receipts, bindings, session revocations, and audit together. Follow [Authentication configuration](../admin/AUTHENTICATION_CONFIGURATION.md) and do not treat the source 0.100.0 persistence as a deployable or production-qualified provider lifecycle.

## Standard operating procedure

1. Confirm the exact source/image/chart versions and immutable digests.
2. Confirm configuration profile, workload identity, public trust, enrollment, KMS/Vault references, and private network policy.
3. Apply checksummed database migrations with the administrative role.
4. Start services in dependency order defined by the deployment profile.
5. Verify liveness, readiness, authenticated no-work cycles, and role/tenant denial.
6. Run a controlled authorized scan or discovery fixture and correlate job/run, provider, audit, and result receipt.
7. Confirm secret/private-key canaries are absent from logs, reports, audit, and retained evidence.
8. Record qualification status honestly; local success is not production qualification.

## Incident triage

Classify before acting:

| Symptom | First checks | Safe response |
|---|---|---|
| API live, not ready | PostgreSQL connectivity, TLS, role/grants, migrations | Restore dependency; do not bypass RLS or switch to admin DSN |
| Worker/collector not ready | Enrollment freshness, certificate/CRL, broker/API reachability, current authority | Restore exact identity/dependency; do not disable peer validation |
| Provider signing failure | Key state, identity permission, algorithm/purpose, region/project, quota | Fail closed, preserve pending work, use governed recovery/rotation |
| Authentication failure | Selected plane/profile, issuer/directory trust, exact group, freshness, clock | Use safe audit correlation; never expose assertions or enable fallback |
| Stale/missing assets | Schedule, last authenticated observation, retirement state, dispatcher outcomes | Investigate source and authority; do not force GREEN |
| Queue growth | Lease health, capacity, dependency latency, dead letters, quotas | Scale only within tested concurrency/resource bounds |
| Audit sink outage | Local mandatory audit continuity and protected capacity | Preserve local audit, alert, forward after recovery; never disable audit |

## Backup, recovery, and upgrades

- Follow [Database operations](../admin/DATABASE_OPERATIONS.md) for backup/PITR/HA.
- Preserve durable worker outbox and exact signed-result idempotency across restarts.
- Rotate workload certificates with bounded public enrollment overlap and remove stale identities.
- Rotate signing keys without allowing historical keys to issue new results.
- Verify credential cleanup or expiry quarantine before permitting another authority on the same target.
- Upgrade with matched signed artifacts, schema compatibility, migration review, rollback/forward-recovery plan, and retained evidence.

Current local recovery tests cover selected process, PostgreSQL stop/start, broker, certificate, and signer scenarios. They do not qualify production HA, multi-zone failover, disaster recovery, or every provider outage.

## Logs, metrics, and audit

Never log passwords, bearer tokens, OAuth codes, assertions, cookies, private-key material, webhook secrets, recovery capabilities, raw provider bodies, source code, or unrestricted local paths. Use fixed error classifications and safe request/job/run identifiers. Owner email and asset metadata may be personal or confidential data and require retention/access controls.

Administrative audit is mandatory and distinct from configurable diagnostics. See [Administrator activity logging](../ADMIN_ACTIVITY_LOGGING.md). Provider telemetry should remain neutral and support on-premises/air-gapped operation; external sinks are optional and cannot become the sole security record.

## Production qualification

Before operating a production profile, execute [Production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and applicable [runbooks](../qualification/). Include availability, least-privilege denial, rotation/revocation, outage/recovery, backup/restore, upgrade/rollback, capacity, observability, audit correlation, and incident response. Retain sensitive evidence in an approved restricted system, not this repository.
