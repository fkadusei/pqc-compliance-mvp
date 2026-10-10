# PostgreSQL control-plane development

Migration 092 separates current job issuance/result acceptance from app.
`make postgres-test` creates/removes temporary loopback test identities;
no cloud account is needed. Normal API startup needs independently provisioned
issuer/receiver sources: [guide](CREATION_DATABASE_AUTHORITY.md). Do not apply
this behavior-changing migration in production without writer drain and
qualification. Historical migrations/rows are not rewritten.

The PostgreSQL slice is the hosted system-of-record foundation. It does not replace the local SQLite history used by `pqcscan scan`; it supports future authenticated web/API job creation, isolated runners, and durable result acceptance.

## Local prerequisites

- Docker Desktop with the engine running.
- Go 1.25 or newer.
- The pgx `database/sql` driver in `go.mod`.

Create the local environment file and replace both example passwords with different random development-only values:

```sh
cp .env.example .env
chmod 600 .env
```

The Compose port binds only to `127.0.0.1`. `.env` is ignored by Git. Never reuse these credentials outside local development, commit them, paste them into issues, or place them in report output.

Validate and start PostgreSQL:

```sh
docker compose config --quiet
docker compose up -d postgres
docker compose ps
docker compose logs --tail 50 postgres
```

The first empty-volume startup creates a SCRAM-authenticated administrative role from `.env`, a separate restricted `pqcscan_app` runtime role, and applies every ordered migration. A dedicated migration grants the application role only explicit DML access and revokes access to migration history. It cannot create database objects or automatically inherit access to tables added later.

## Migration model

SQL migrations live in `internal/storage/postgres/migrations` and are embedded in the Go binary. `ApplyMigrations` acquires a session-level PostgreSQL advisory lock, applies each new migration in a serializable transaction, records its SHA-256 checksum, and refuses a changed migration that was already recorded. Apply migrations with the administrative connection; never grant migration privileges to the runtime application role.

The initial Docker entrypoint is only bootstrap convenience for a new local volume. Existing volumes must use the migration runner. Production deployments must run the same migration artifact as a controlled pre-deployment job with backup, rollback, and compatibility procedures.

Build and run the migration utility with an administrative DSN supplied through the environment, never a command-line argument:

```sh
make build-db
export PQC_POSTGRES_ADMIN_DSN="host=127.0.0.1 port=5432 dbname=pqcscan user=pqcscan_admin password=YOUR_ADMIN_PASSWORD sslmode=disable"
./bin/pqcscan-db migrate
```

`sslmode=disable` is acceptable only for the localhost development container. Managed, dedicated, BYOC, and on-premises production connections must verify TLS according to the customer deployment policy.

## Runtime transaction boundary

Every runtime operation starts a transaction and sets `app.organization_id` locally for that transaction. Row-level security is enabled and forced on all hosted business tables. Composite primary/foreign keys also carry `organization_id`, so result, receipt, lease, key, job, asset, immutable asset-context, registered policy-profile, and normalized evidence-import records cannot cross an organization.

The runtime role is a defense-in-depth database identity, not a replacement for API authorization. The v0.24 API derives the organization from its authenticated principal and does not expose tenant selection in browser/runner bodies or query parameters. Production identity adapters remain required; see `CONTROL_PLANE_API.md`.

Job leasing uses `FOR UPDATE SKIP LOCKED`, one active-lease uniqueness, monotonically increasing attempts, a compatible runner version, and the exact distinct ordered ML-DSA-65/Ed25519 key pair requested by the authenticated runner. Both keys must be registered under their declared algorithms and valid at lease time. The lease persists the profile and both IDs; generated constant algorithm columns and composite foreign keys independently prevent algorithm substitution. Repository leases also generate a 256-bit acquisition capability inside the leasing transaction, return it once, and persist only its SHA3-384 digest. The shared transaction boundary retries PostgreSQL serialization failures (`40001`) and deadlock victims (`40P01`) at most three times after the first attempt; other errors fail immediately.

Hybrid result acceptance locks the job, reloads the authoritative job, lease, both runner keys, and prior receipt, invokes the deterministic all-of validator, then writes the full dual-signed submission, immutable report/envelope, signer-bound unique receipt, closed lease, terminal job state, and audit event in one serializable transaction. Rows created before the hybrid migration are backfilled as `Ed25519-v1`; only those legacy leases can use the old acceptance path. New legacy leases cannot be created.

Private runner keys are never accepted or stored. `runner_keys.public_key` contains either a 32-byte Ed25519 public verification key or a 1,952-byte ML-DSA-65 public verification key, and PostgreSQL binds each size to its declared algorithm. Rotation registers a new immutable key ID; revocation timestamps an existing row and preserves receipt/audit relationships. Production runners must keep private signing keys in an approved platform keystore, Vault, HSM, or KMS integration.

`policy_profiles` is an immutable tenant registry. Its primary key binds organization, ID, and version; the complete strict profile JSON and deterministic algorithm-labelled digest are retained. Migration 007 expands the original SHA-256 constraint without rewriting applied migration history. New records use SHA3-384; legacy SHA-256 plus reviewed SHA-384 and SHA3-512 encodings remain verifiable through a closed allowlist. Forced RLS applies, and the runtime role receives only INSERT and SELECT. A database constraint requires an organization issuer matching the tenant, independently preventing the tenant API from impersonating a platform, regional, or industry publisher. There is no update or delete operation. Registration alone remains non-executable; migration 016 permits an administrator to bind one exact registered profile to one repository asset's automatic scans through an append-only dispatch configuration. General profile composition and official external profiles still require future governed signed-publisher and precedence work.

Migration 008 adds `asset_attribute_sets` and `asset_relationships`. Both are immutable versioned registries with forced RLS and INSERT/SELECT-only runtime grants. Attribute rows reference one governed asset; relationship rows use organization-bearing foreign keys for both source and target and reject self-edges. The full strict JSON, validity/provenance fields, server actor, state, timestamp, and closed algorithm-labelled digest are retained. Registration validates the embedded catalog and actor/source binding before insertion, and every successful new row writes an audit event in the same serializable transaction. These tables are descriptive context only; PostgreSQL exposes no stored procedure or trigger that traverses them, schedules work, sends notifications, or changes scan decisions.

Migration 009 adds `evidence_imports`. Each immutable row references one governed asset and explicitly records external acquisition, source identity, collection time, customer-attested trust, partial visibility, independently recomputed posture, payload identity, normalization identity, actor, and audit state. The table stores only validated normalized JSON; it has no source-payload column. Forced RLS and INSERT/SELECT-only runtime grants apply. Exact retries return the original record, while changed content under the same import ID is rejected.

Migration 010 adds the production worker lease-lifecycle foundation. `scan_jobs` records cancellation intent, server-owned failure counts, and terminal reason/time; `scan_leases` records last heartbeat and renewal count; `scan_job_failures` stores one immutable closed classification per job attempt. Migration 011 permits the closed `CANCELLED` disposition so a failure report that races with administrator cancellation remains exactly idempotent without incrementing the failure count. The failure table has no raw message, stack trace, provider response, or arbitrary-details column. Forced RLS applies and the runtime role can insert/read classifications but cannot update, delete, truncate, reference, or trigger the table. Renewal, cancellation finalization, failure insertion, lease closure, job transition, and audit use serializable tenant transactions with optimistic versions.

Migration 012 adds only the paired `RESOURCE_GOVERNANCE/JOB_RUNTIME_EXCEEDED` classification. PostgreSQL constrains both values and their pairing; runtime-limit reports still use the existing immutable, forced-RLS, message-free attempt record.

Migration 013 adds the nullable 48-byte SHA3-384 repository-acquisition capability digest and a database-constrained 0–32 credential-authorization counter to each lease. Legacy leases remain readable but cannot authorize a contract-2.0 repository credential because they have no digest. Migration 014 adds the closed `credential_broker` audit actor type without changing already-applied migration history. The authorization transaction locks the lease and job, checks exact tenant/runner/job/lease/attempt/target authority plus current state, expiry, and cancellation, performs a constant-time digest comparison, increments bounded use, and audits success or denial. Plaintext capability and provider token are never stored.

Migration 024 adds append-only `repository_credential_revocation_events`. AUTHORIZED is inserted before provider access with a conservative 65-minute quarantine; ISSUED stores only an algorithm-labelled SHA3-384 fingerprint and provider expiry; narrowly proven pre-provider failure may append NOT_ISSUED; and broker-owned provider cleanup appends CLEANUP_CONFIRMED only after a separate fingerprint authorization. A different lease for the same tenant/provider/integration/repository is denied while uncertainty remains and is released by confirmation or recorded expiry. The exact authority has a four-record unresolved ceiling. Forced RLS, composite lease foreign keys, immutable INSERT/SELECT-only runtime grants and fixed audit apply. There is no bearer-token, capability, provider-body, private-key or raw-error column.

Migration 025 adds the separate append-only `collector_credential_revocation_events` lifecycle. It binds each event through an organization-bearing foreign key to immutable collector run authority and copies only server-governed collector, run, integration, scope, asset, repository and ref metadata. It has the same secret-free AUTHORIZED/ISSUED/NOT_ISSUED/CLEANUP_CONFIRMED model, four-record exact-run ceiling, repository advisory lock, cross-run quarantine, confirmation/expiry release, fingerprint substitution denial, forced RLS and INSERT/SELECT-only runtime grants. It does not merge worker and collector authority or add a provider-token field.

Migration 015 adds immutable authenticated repository observations and atomic `PENDING` scan intents for `NEW` or `CHANGED` state. Migration 016 adds append-only per-asset dispatch configurations and immutable per-observation outcomes. The dispatcher resolves only server-governed owner, repository, policy, ruleset, evidence, execution, compatibility, and deadline authority. It inserts one deterministic job and `JOB_CREATED` outcome or one fixed-code `REJECTED` outcome in the same serializable tenant transaction. A transaction advisory lock claims the exact tenant/observation without requiring `UPDATE` privilege on the intent; SHA3-384 execution identity, deterministic job/outcome uniqueness, and a partial unique index suppress repeated-state duplicates and safely retry concurrent stale snapshots. Both new tables force RLS and grant the runtime role only INSERT and SELECT; provider payloads, URLs, credentials, local paths, raw errors, and private keys have no fields.

## Live integration test

The tagged integration suites are opt-in so ordinary `go test ./...` never requires a database. They create random organizations and remove them afterward. They verify default-deny RLS without tenant context, migration-024 pre-issuance state, four-record ceiling, cross-lease quarantine, expiry release, cleanup fingerprint substitution denial, broker-owned confirmation and secret canaries, governed asset/job/key creation, immutable policy-profile, asset-context, and normalized evidence-import registration/read/conflict/tenant isolation/audit, same-tenant references, authenticated catalog/context/import APIs, external source/trust/status labels, Ed25519 and ML-DSA-65 public-key constraints, rotation, idempotent audited revocation, cross-tenant revocation denial, authenticated HTTP role/tenant binding, exact-pair leasing, digest-only acquisition-capability persistence, wrong-capability and cancellation denial, broker audit, lease renewal chronology, queued/running cancellation, classified retries and dead-letter idempotency, Ed25519-only downgrade denial, component-tamper rollback, atomic hybrid persistence, retained dual-signature evidence, exact idempotent retries, two-runner lease contention, governed dispatch configuration replay/conflict, exact owner/target/policy resolution, deterministic job creation, repeated-state duplicate rejection, fixed closed rejections, concurrent dispatchers, append-only grants, dispatch RLS, and migration-023 webhook reference activation/revocation replay/concurrency/overlap/rollback/tenant/audit/runtime closure.

```sh
export PQC_POSTGRES_ADMIN_TEST_DSN="$PQC_POSTGRES_ADMIN_DSN"
export PQC_POSTGRES_APP_TEST_DSN="host=127.0.0.1 port=5432 dbname=pqcscan user=pqcscan_app password=YOUR_APP_PASSWORD sslmode=disable"
make postgres-test
```

Do not point the integration test at production. Although it uses a randomized organization and scoped cleanup, it performs real writes and concurrency operations.

The cloud-free unit/loopback profile is `make test-local`; it does not require PostgreSQL. See `LOCAL_AND_PRODUCTION_PROFILES.md` for the stable boundary between local and production adapters.

## Stop and reset

Stop the service without removing data:

```sh
docker compose stop postgres
```

`docker compose down -v` deletes the local PostgreSQL volume and all control-plane data. Use it only when intentionally resetting a disposable development database.

## Production differences

The Compose topology is for evaluation only. Production requires managed or customer-operated PostgreSQL with encrypted transport, managed secrets, backups and point-in-time recovery, monitored capacity, least-privileged migration/runtime identities, HA as required, private networking, audit export, and a pinned/signed image supply chain. Application connections must use bounded pools and TLS verification. Direct database access by browsers, scanners, or customer repository code is prohibited.
