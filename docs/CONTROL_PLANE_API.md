# Authenticated control-plane API development

The future browser consumes this API only through the same-origin Go BFF selected by ADR 0104. Customer API gateways may provide edge controls but do not replace BFF session handling or control-plane tenant/role authorization. The browser never receives an OAuth/provider token or connects directly to PostgreSQL. See [Detailed Frontend Architecture](PQCSCAN_FRONTEND_ARCHITECTURE.html).

ADR 0107 implements the first exact BFF read bridge for `GET /v1/dashboard/portfolio-summary`, `GET /v1/dashboard/assets` and `GET /v1/dashboard/assets/{asset_id}` only. ADR 0108 enriches the existing detail response without adding another proxied operation. The BFF revalidates the browser session and role, reconstructs the closed query, and calls this API through a server-only organization-bound evaluation credential. No browser header/cookie is forwarded and no arbitrary control-plane route is proxied. Production delegated BFF identity remains required; the evaluation static credential cannot be selected in production mode.

`GET /v1/dashboard/assets/{asset_id}/relationships` returns pages of at most 100 current direct edges with direction, catalog label, related asset, provenance confidence and validity; it excludes attributes and recursive traversal. `GET /v1/dashboard/audit` returns pages of at most 100 organization events with exact totals but no raw details or actor identifier.

`GET /v1/dashboard/assets/{asset_id}/history` returns paginated immutable native/import evidence summaries in descending chronology. `GET /v1/dashboard/assets/{asset_id}/history/compare` requires exact baseline/current source kinds and IDs from that asset and is not limited to the first history page. Reversed chronology and missing/substituted entries fail closed; native/import comparisons return `NON_EQUIVALENT_ACQUISITION` and never claim comparable coverage.

## Dashboard inventory query

`GET /v1/dashboard/assets` requires an authenticated organization-administrator user and derives organization authority server-side. It accepts `limit`, `cursor` and a closed exact filter set: `type`, `platform`, `owner_team`, `source_kind`, `pqc_status`, `classical_status`, and `standards_status`, each at most once. `limit` defaults to 50 and is capped at 100. Results use fixed case-folded asset-name then asset-ID ordering and schema 1.1.0 in [dashboard-asset-page.schema.json](schema/dashboard-asset-page.schema.json). Inventory rows include minimized latest source/trust/visibility and three-dimension posture, but not owner email, evidence ID or report content.

Opaque cursors bind the exact resource, server snapshot, normalized filter set and relevant asset/evidence/continuation keys but grant no authority. They expire after fifteen minutes and cannot be replayed across endpoints, assets, evidence or filters. If mutable portfolio/latest-evidence state changes after a dependent snapshot, the API returns HTTP 409 with `stale_snapshot`; clients restart pagination. Invalid, unknown, duplicated, non-canonical or oversized query values return HTTP 400 `invalid_query`.

`GET /v1/dashboard/portfolio-summary` returns exact server-computed source, visibility and PQC/classical/standards counts with explicit `no_evidence` buckets. The browser must not aggregate organization posture from a partial asset page.

`GET /v1/dashboard/assets/{asset_id}/findings` and `/cbom` page sanitized items for the latest evidence. They expose no snippets, locations, semantic facts, remediation, stored JSON or report body. The compatibility `/artifacts` route remains a maximum-100 preview and does not accept pagination parameters.

`GET /v1/dashboard/assets/{asset_id}` returns schema 1.4.0 current owner contact/authority, an optional reviewed enterprise-context projection and the latest evidence summary. Owner authority is explicitly `GOVERNED_ASSET_RECORD`/`NOT_DIRECTORY_VERIFIED`. Context contains at most seven reviewed fields from the latest currently valid digest-verified attribute set with version/provenance/confidence/validity; arbitrary attributes and source IDs stay server-side. Latest evidence preserves separate PQC/classical/standards status, bounded coverage and observed time. It returns at most 100 sorted unique algorithms from normalized findings and CBOM declarations with exact total/truncation, observed-versus-declared basis, categories/uses, active/suppressed detections and server status counts. Each item additively includes maximum-64 typed key size/estimated strength/curve/mode/padding/digest/protocol/group/signature/parameter-set/PBKDF2/tag/operation values with explicit truncation. The new `npm_reconciliation` assessment distinguishes latest accepted native report-1.6 comparison from historical native absence and external imports; compared data is capped at 100 sorted safe claims with total/counts/truncation and `TARGET_CONTROLLED_RECORDS` basis. It omits top-level slot paths and raw lock metadata, never claims installation/runtime use and does not affect posture. Native evidence includes the hybrid signature profile and lease-bound trust; imported evidence retains source identity, customer-attested trust and partial visibility. It returns no report blob, finding evidence, source path, semantic fact, arbitrary context or browser-derived score and never guesses absent parameters.

## Collector operations

Organization administrators may call `GET /v1/discovery/collector-telemetry` for a fixed, identifier-free 24-hour aggregate and `GET /v1/discovery/collector-runs/{run_id}` for an exact-run closed-code inspection. `POST /v1/discovery/collector-runs/{run_id}/recoveries` accepts only `schema_version`, an idempotent `request_id`, and `OPERATOR_RETRY`, `TRANSIENT_FAILURE`, or `LOST_RESPONSE`. Recovery is allowed only for an immutable failed run with unchanged active governance and no prior or overlapping recovery. It creates a new short-lived authority and never reopens the source run. All three routes require an authenticated organization administrator; collector, runner, controller, and broker principals are denied.

Version 0.24 added the first executable HTTP boundary over the PostgreSQL control-plane repository. The current unreleased path includes hybrid-PQC result authority, organization-admin governed discovery dispatch, and scheduled expected-evidence lifecycle configuration/reconciliation. It remains an API/runner foundation, not the future browser dashboard and not a production identity provider.

## Security boundary

- The authenticated principal supplies `organization_id`, subject, principal type, and roles. Request bodies cannot select an organization or `requested_by` actor.
- Organization administrators can govern assets, register immutable asset attributes and relationships, read the reviewed relationship catalog, register immutable policy-profile documents, bind exact dispatch and lifecycle schedule/scope authority, reconcile one due visibility transition for evaluation, explicitly retire an asset, dispatch one pending intent, import customer-attested external evidence, create jobs, and register runner public keys. Runner principals can lease jobs and submit results. Credential-broker principals can only redeem repository authority for their own organization. Discovery-controller principals can only reconcile one due lifecycle transition for their own authenticated organization. The roles are not interchangeable.
- Job creation reloads the governed asset and owner from PostgreSQL; clients cannot replace that immutable snapshot in a job request.
- Organization provisioning, asset updates, job creation, runner-key registration, leasing, and result acceptance write actor-bound audit events in the same transaction as their state change.
- Runner ID comes from the authenticated runner subject. A result whose signed envelope names another tenant or runner is rejected before storage.
- PostgreSQL row-level security remains defense in depth. The API authorization decision is the primary tenant boundary.
- JSON bodies are strict and bounded. Unknown fields, trailing JSON values, unsupported media types, and oversized requests fail closed.
- Every new lease binds the exact ordered `ML-DSA-65+Ed25519-v1` signer pair requested by the authenticated runner. Hybrid result content must carry both valid component signatures and the current active lease. Transport authentication does not replace content authentication.
- Every repository lease also returns a cryptographically random 256-bit acquisition capability exactly once. PostgreSQL stores only its SHA3-384 digest; the capability is never an audit, report, outbox, or database field in plaintext.
- Private runner keys are never accepted. The key registration endpoint accepts only a public Ed25519 or ML-DSA-65 key whose decoded size matches its declared algorithm.

Every response is `application/json` except an empty `204` lease response. Errors have a stable `error.code`, a generic message, and `request_id`. Responses use `Cache-Control: no-store`, a restrictive content security policy, and `X-Content-Type-Options: nosniff`.

## Local development authentication

The included static bearer authenticator is only a development/test adapter. It hashes configured tokens immediately and never retains plaintext tokens after startup. Tokens must contain 32–4096 non-whitespace characters. The credential file must be a regular file with mode `0600` on Unix-like systems and is excluded from Git by the recommended `.api-credentials.json` name.

Production profiles must replace the user adapter and enable the workload adapter:

- OIDC validation for administrators, including issuer, audience, expiry, organization, subject, and role claims;
- the implemented TLS 1.3 mTLS workload authenticator for runners, credential brokers, and discovery controllers, backed by approved certificate issuance, renewal, and revocation; and
- TLS at the service or a trusted ingress/service-mesh boundary.

The service binds to `127.0.0.1:8080` by default. A non-loopback plaintext listener requires the explicit `PQC_API_ALLOW_PLAINTEXT_NON_LOOPBACK=true` acknowledgement and is appropriate only behind a trusted TLS-terminating network boundary.

When `PQC_API_MTLS_IDENTITIES_FILE`, `PQC_API_TLS_CERT_FILE`, `PQC_API_TLS_KEY_FILE`, and `PQC_API_TLS_CLIENT_CA_FILE` are supplied together, the service directly serves TLS 1.3. Runner, broker, and discovery-controller routes require a verified enrolled client certificate and reject bearer headers. The strict SPIFFE path derives organization, subject, principal type, and role; the registry binds it to the exact certificate SHA-384 fingerprint. Static workload records are forbidden in this mode. See `WORKLOAD_IDENTITY_OPERATIONS.md`, ADR 0045, and ADR 0062.

## Start locally

Complete the PostgreSQL setup in `POSTGRES_DEVELOPMENT.md`, then run:

```bash
cp config/api-credentials.example.json .api-credentials.json
chmod 600 .api-credentials.json
# Replace all four example tokens with different random values.

set -a
source .env
set +a

export PQC_POSTGRES_ADMIN_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=$PQC_POSTGRES_ADMIN_USER password=$PQC_POSTGRES_ADMIN_PASSWORD sslmode=disable"
export PQC_POSTGRES_APP_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=pqcscan_app password=$PQC_POSTGRES_APP_PASSWORD sslmode=disable"
export PQC_API_CREDENTIALS_FILE=.api-credentials.json

# Set sources through approved operator-owned credential custody first.
: "${PQC_POSTGRES_JOB_ISSUER_DSN:?Set the distinct job-issuer source}"
: "${PQC_POSTGRES_RESULT_RECEIVER_DSN:?Set the distinct result-receiver source}"

make postgres-migrate
./bin/pqcscan-db provision-organization --id example-org --name "Example Organization"
make build-api
./bin/pqcscan-api
```

Use only disposable development tokens. Do not put a token directly on a command line or in shell history; load it from an approved secret source into a shell variable before using `curl`.

## Routes

| Method and path | Principal | Purpose |
|---|---|---|
| `GET /healthz` | Public | Process liveness only; it does not disclose tenant or database state |
| `GET|HEAD /livez` | Public probe | Alias for process liveness with no dependency or tenant detail |
| `GET|HEAD /readyz` | Public probe | One-second PostgreSQL readiness bit; database errors are suppressed |
| `GET|HEAD /metrics` | Metrics scraper | Minimal secret-safe API readiness gauge |
| `PUT /v1/assets/{asset_id}` | Organization administrator | Create/update governed asset and person owner |
| `GET /v1/dashboard/assets` | Organization administrator | Read fixed-order filtered portfolio pages with minimized latest posture/provenance |
| `GET /v1/dashboard/portfolio-summary` | Organization administrator | Read exact organization source/visibility/three-posture counts including no evidence |
| `GET /v1/dashboard/assets/{asset_id}` | Organization administrator | Read owner contact, coverage and latest authoritative evidence detail |
| `GET /v1/dashboard/assets/{asset_id}/artifacts` | Organization administrator | Read the compatibility maximum-100 latest sanitized finding/CBOM preview |
| `GET /v1/dashboard/assets/{asset_id}/findings` | Organization administrator | Page latest sanitized findings without source evidence or remediation |
| `GET /v1/dashboard/assets/{asset_id}/cbom` | Organization administrator | Page latest sanitized CBOM components |
| `GET /v1/dashboard/assets/{asset_id}/history` | Organization administrator | Page immutable native/import posture history |
| `GET /v1/dashboard/assets/{asset_id}/history/compare` | Organization administrator | Compare exact same-asset evidence posture with acquisition equivalence disclosed |
| `GET /v1/dashboard/assets/{asset_id}/relationships` | Organization administrator | Page current direct one-hop relationship summaries |
| `GET /v1/dashboard/audit` | Organization administrator | Page minimized organization audit summaries without actor IDs/details |
| `POST /v1/assets/{asset_id}/attribute-sets` | Organization administrator | Register one immutable versioned set of bounded `organization.*` asset attributes |
| `GET /v1/assets/{asset_id}/attribute-sets/{version}` | Organization administrator | Read one exact tenant-scoped immutable attribute-set version |
| `GET /v1/asset-relationship-types` | Organization administrator | Read the complete reviewed relationship catalog with forward/inverse labels |
| `POST /v1/asset-relationships` | Organization administrator | Register one immutable typed directed relationship between two governed assets |
| `GET /v1/asset-relationships/{relationship_id}/versions/{version}` | Organization administrator | Read one exact tenant-scoped immutable relationship version |
| `POST /v1/policy-profiles` | Organization administrator | Register one immutable non-executable policy profile; registration does not activate it |
| `GET /v1/policy-profiles/{profile_id}/versions/{version}` | Organization administrator | Read one tenant-scoped immutable registered profile and its server-authored audit metadata |
| `POST /v1/evidence-imports` | Organization administrator | Normalize and register one digest-bound external PQCScan/SARIF/CycloneDX evidence envelope |
| `GET /v1/evidence-imports/{import_id}` | Organization administrator | Read one exact immutable normalized external import and its source/trust metadata |
| `POST /v1/assets/{asset_id}/discovery-dispatch-configs` | Organization administrator | Append one exact asset repository/policy/rules/evidence/execution configuration version; a disabled latest version revokes automatic dispatch |
| `POST /v1/discovery/dispatch` | Organization administrator | Resolve and close one pending intent as one immutable job or fixed rejection; body must be `{}` |
| `POST /v1/discovery/providers/github/{hook_id}` | GitHub webhook HMAC | Verify and map one bounded push delivery, then atomically accept its normalized observation; no user bearer token |
| `POST /v1/assets/{asset_id}/discovery-lifecycle-configs` | Organization administrator | Append one exact bounded integration/scope cadence and stale/missing threshold version |
| `POST /v1/discovery/lifecycle/reconcile` | Organization administrator | Evaluate and append one due expected-evidence visibility transition; body must be `{}` |
| `POST /v1/controller/discovery/lifecycle/reconcile` | Discovery controller | Workload-only one-organization transition request; body must be `{}` and no due work returns `204` |
| `POST /v1/collector/runs/lease` | Repository collector | Workload-only server-selected due run; body must be `{}` and no due work returns `204` |
| `POST /v1/collector/runs/{run_id}/observations` | Repository collector | Submit one normalized exact-run `repository-collector` observation while authority is active |
| `POST /v1/collector/runs/{run_id}/outcomes` | Repository collector | Close one exact run with immutable COMPLETE or fixed-code FAILED coverage |
| `POST /v1/discovery/integrations/{integration_id}/webhook-secret-activations` | Organization administrator | Compare-and-append one opaque active version with optional bounded prior overlap |
| `POST /v1/discovery/integrations/{integration_id}/webhook-secret-revocations` | Organization administrator | Immediately append one fixed-reason revoked state; no secret or provider material is accepted |
| `GET /v1/discovery/integrations/{integration_id}/webhook-secret-governance` | Organization administrator | Return state/version/expiry/runtime availability and fixed 24-hour event counts without opaque references |
| `POST /v1/assets/{asset_id}/discovery-retirements` | Organization administrator | Explicitly retire one governed asset using a unique request ID, non-future effective time, and closed reason |
| `POST /v1/scan-jobs` | Organization administrator | Create a server-authored policy-bound job 1.1, or explicitly request repository-root npm comparison with `npm_reconciliation_required: true` for job 1.2 and a compatible registered profile |
| `POST /v1/scan-jobs/{job_id}/cancel` | Organization administrator | Request cancellation; queued work terminates immediately and running work stops at its next authenticated heartbeat |
| `POST /v1/runners/{runner_id}/keys` | Organization administrator | Register one Ed25519 or ML-DSA-65 public verification key |
| `POST /v1/runners/{runner_id}/keys/{key_id}/revoke` | Organization administrator | Idempotently revoke one registered public key; body must be `{}` |
| `POST /v1/runner/leases` | Runner | Lease the oldest compatible job; policy-bound jobs require exact policy-result 1.3 capability |
| `POST /v1/runner/policy` | Runner | Read only the exact registered profile selected by the current authenticated runner lease |
| `POST /v1/runner/leases/{lease_id}/heartbeat` | Runner | Renew the exact active lease and receive cancellation state |
| `POST /v1/runner/failures` | Runner | Atomically report one closed, message-free failure classification for the exact active attempt |
| `POST /v1/runner/results/hybrid` | Runner | Verify both lease-bound signatures; for job 1.1 recompute the signed policy decision from the immutable profile before atomic acceptance |
| `POST /v1/runner/results` | Runner | Transitional Ed25519 acceptance for pre-migration legacy leases only; no new legacy leases are issued |
| `POST /v1/credential-broker/repository-authorizations` | Credential broker | Redeem one exact repository credential request against current tenant/job/lease state |
| `POST /v1/credential-broker/repository-issuances` | Credential broker | Append secret-free fingerprint/expiry state before token delivery |
| `POST /v1/credential-broker/repository-non-issuances` | Credential broker | Close only a proven pre-provider non-issuance |
| `POST /v1/credential-broker/repository-cleanup-authorizations` | Credential broker | Match current credential ID/fingerprint before provider revocation |
| `POST /v1/credential-broker/repository-cleanups` | Credential broker | Append cleanup confirmation after the broker receives a closed provider outcome |
| `POST /v1/credential-broker/collector-authorizations` | Credential broker | Redeem one complete exact collector authority while its run remains active |
| `POST /v1/credential-broker/collector-issuances` | Credential broker | Append secret-free collector fingerprint/expiry state before token delivery |
| `POST /v1/credential-broker/collector-non-issuances` | Credential broker | Close only a proven collector pre-provider non-issuance |
| `POST /v1/credential-broker/collector-cleanup-authorizations` | Credential broker | Match collector, credential ID and fingerprint before provider revocation |
| `POST /v1/credential-broker/collector-cleanups` | Credential broker | Append collector cleanup confirmation after broker-owned provider cleanup |

`POST /v1/scan-jobs` intentionally omits `organization_id`, `job_id`, `requested_at`, `requested_by`, and the asset/owner snapshot. The server supplies those fields and requires a matching registered policy. For job 1.2, the explicit npm boolean is accepted only on a repository asset whose registered profile lists job 1.2 and report 1.6. `POST /v1/runner/leases` omits `organization_id` and `runner_id`; a runner advertises `policy_result_schema_version: "1.3.0"` for job 1.1 and additionally `npm_reconciliation_schema_version: "1.0.0"` for job 1.2. Policy-only and legacy runners cannot lease job 1.2. `POST /v1/runner/policy` accepts only job ID, lease ID and attempt, deriving tenant/runner from authentication. An unavailable required root pair fails before signing; it never falls back to report 1.5.

The API's default `PQC_API_REPORT_SCHEMA_VERSIONS` remains `1.5.0,1.4.0`. Report 1.6 must be deliberately added to this receiver compatibility list after deploying a capable receiver/worker, alongside a registered profile listing job 1.2 and report 1.6. The request flag alone cannot bypass that rollout gate. ADR 0274 makes all three compatibility lists closed, duplicate-free and bounded at startup. Report 1.7 is not a configurable value; listing it fails before the API listens. A present empty list fails rather than restoring defaults. Removing 1.6 blocks new acceptance but preserves an exact previously accepted receipt retry.

Signed legacy/hybrid result submissions and their envelopes now reject
duplicate JSON keys at every level (including escaped equivalents), invalid
UTF-8, multiple values and bodies beyond the 16-MiB/depth-80/1,000,000-token
ingress budget before schema or typed decoding. HTTP errors are minimized;
rejected source values are not echoed. This is current-path admission
hardening under ADR 0275, not report-1.7 enablement.

Policy profile schema 1.0.0 accepts only bounded selectors over normalized asset/scanner/rule/algorithm/operation fields and a closed set of typed requirements. It does not accept scripts, regular expressions, templates, queries, credentials, paths, or arbitrary expressions. IDs and versions are immutable. This tenant endpoint accepts only organization-issued profiles naming the authenticated organization; it cannot impersonate a platform, regional, or industry authority. Official external profiles require the later trusted signed-publisher path. Exact retries return the original audit metadata, and changed content under the same identity returns `409`. Responses use state `REGISTERED`; registration alone remains non-executable. An administrator activates exactly one profile for one asset's automatic repository scans only by appending a strict dispatch configuration. General precedence/composition and signed distribution remain absent, and schema validity does not make a profile an authoritative external standard.

Dispatch configuration schema 1.0.0 binds one governed repository asset to one exact integration, repository and full ref, one registered policy profile, a scan-job-compatible content-addressed ruleset, evidence policy, execution mode, compatibility versions, and bounded deadline. The authenticated organization and actor are never body fields. Versions are contiguous and immutable; the greatest version is authoritative, and `enabled:false` is an append-only revocation. The dispatch route accepts only `{}` and selects one eligible intent inside tenant RLS. Its response is `JOB_CREATED`, `REJECTED`, or final `DEAD_LETTERED` with fixed codes. Unexpected internal failures append only a fixed `DISPATCH_INTERNAL_ERROR` attempt, then return `503 dispatch_retry_scheduled`; no raw error is stored or returned. Provider payloads, credentials, URLs, local paths, source, raw errors, and private keys have no configuration, attempt, or outcome field.

GitHub discovery ingress is enabled only when `PQC_API_GITHUB_DISCOVERY_FILE` names a strict private regular non-symlink schema-3.0.0 configuration. It maps an opaque route plus exact installation/repository IDs to one organization, integration, asset, and internal repository identity. It forbids `secret_references`; schema 2.0.0 no longer starts. For every request, the hosted adapter derives one active and optional previous opaque reference from the latest forced-RLS migration-023 event. A previous version expires first and overlaps for at most 24 hours. `PQC_API_GITHUB_WEBHOOK_SECRET_ADAPTER=development_file` plus `PQC_API_GITHUB_WEBHOOK_SECRETS_FILE` explicitly enables the evaluation-only resolver. `vault_kv_v2_cert` plus `PQC_API_GITHUB_WEBHOOK_VAULT_FILE` enables the strict certificate-authenticated Vault adapter: opaque references map to exact KV mount/path/field/version, HTTPS and exact mTLS/SPIFFE/server trust are required, tokens are short-lived and memory-only, and deleted/destroyed/substituted data fails closed. Unknown/missing adapters fail and there is no fallback. Requests require JSON, a body at most 64 KiB, `X-GitHub-Delivery`, `X-GitHub-Event: push`, and exact `X-Hub-Signature-256`. Authentication occurs before PostgreSQL-coordinated tenant/integration rate admission. Fixed responses distinguish authentication failure, rejected event, payload/media failure, observation conflict, authenticated rate limiting, busy, and unavailable states without echoing identifiers or provider errors. Live Vault/GitHub qualification remains required.

Webhook governance request schema 1.0.0 is documented in `docs/schema/webhook-secret-governance.schema.json`. Initial activation uses `expected_current_version: 0` and zero overlap. A rotation supplies the current version and a positive overlap of at most 86400 seconds; the server derives UTC activation time and the prior cutoff. Revocation supplies the current version and one of `COMPROMISED`, `CUSTODY_UNAVAILABLE`, `INTEGRATION_DISABLED`, or `OPERATOR_EMERGENCY`. Request IDs are tenant-unique and exactly idempotent; changed reuse returns `409`. Competing requests based on the same current version cannot both append. Historical reference/version reuse, an ungoverned integration, secret-bearing/unknown fields, invalid chronology, and blind last-write-wins fail closed. Accepted audit fields contain request/version/digest/expiry/fixed reason metadata but no opaque reference, secret, HMAC, payload, Vault path, token, or provider response.

Initial activation body:

```json
{
  "schema_version": "1.0.0",
  "request_id": "activate-github-main-001",
  "integration_id": "github-app-main",
  "expected_current_version": 0,
  "reference": "vaultkvv2://github-main/v1",
  "secret_version": "v1",
  "valid_until": "2027-08-22T00:00:00Z",
  "previous_overlap_seconds": 0
}
```

Emergency revocation body after governance version 1:

```json
{
  "schema_version": "1.0.0",
  "request_id": "revoke-github-main-001",
  "integration_id": "github-app-main",
  "expected_current_version": 1,
  "reason_code": "COMPROMISED"
}
```

Lifecycle configuration schema 1.0.0 binds one governed repository asset to the exact integration already authorized for dispatch, one operator-owned scope ID, a bounded cadence, and ordered stale/missing thresholds. Versions are contiguous, immutable, SHA3-384-addressed, and actor-audited. Reconciliation uses server time and accepts only `{}`; it appends one changed `AWAITING`, `CURRENT`, `STALE`, or `MISSING` event and never changes posture. `MISSING` means expected evidence is absent, not that the asset was deleted. Retirement uses only `DECOMMISSIONED`, `DUPLICATE`, or `REPLACED`, is exact-request idempotent, and is terminal in this slice. New observations, new lifecycle versions, and pending discovery dispatch fail closed after retirement. The administrator route remains for evaluation/troubleshooting. The separate authenticated controller route returns `204` when no transition is due and grants no schedule, retirement, scan, or cross-tenant authority.

Asset attribute and relationship schema 1.0.0 are similarly strict, bounded, immutable, and non-executable. Both relationship endpoints require the source and target to be governed assets in the authenticated organization. Manual provenance must identify the authenticated administrator; imports identify a bounded source. Unknown types are rejected against the reviewed catalog. Optional attributes must use `organization.*` keys with primitive or short-list values; nested objects, secrets, scripts, queries, unknown fields, self-edges, and invalid validity windows fail closed. Exact retries return the original record and changed content under the same identity returns `409`. The current API exposes only catalog, registration, and exact version reads—no arbitrary traversal, inference, mutation, notification, scan trigger, or policy/readiness behavior. See `ASSET_RELATIONSHIPS.md`.

External evidence envelope schema 1.0.0 accepts PQCScan report 1.4, SARIF 2.1.0, and CycloneDX 1.6 JSON projections. The server derives tenant and actor, reloads the governed asset, validates format/target/time/digest/size, and applies a reviewed adapter. Responses explicitly label `acquisition_type`, source product/version/integration, `CUSTOMER_ATTESTED` trust, and `PARTIAL` visibility. Source status is non-authoritative. Known risks may produce RED/YELLOW, but imported evidence cannot produce aggregate GREEN. Only normalized JSON is persisted; the uploaded payload, raw messages, and code excerpts are not. See `EXTERNAL_EVIDENCE_INGESTION.md` and ADR 0039.

A runner requests a lease using public-key references for private keys it actually controls:

```json
{
  "runner_version": "0.24.0",
  "execution_mode": "managed",
  "signature_profile": "ML-DSA-65+Ed25519-v1",
  "signers": [
    {"key_id": "ml-key-002", "algorithm": "ML-DSA-65"},
    {"key_id": "key-001", "algorithm": "Ed25519"}
  ],
  "ttl_seconds": 300
}
```

Order is contractual: ML-DSA-65 is first and Ed25519 second. Both IDs must be distinct, registered to the authenticated runner and organization, active for the lease time, and declared under the matching algorithm. The control plane does not silently choose a key because only the runner knows which private keys it can use. The response repeats the authoritative profile and signer pair inside the lease and includes `acquisition_grant` for memory-only repository acquisition. Missing, revoked, expired, reordered, substituted, or legacy-only pairs fail closed.

The credential-broker authorization endpoint accepts repository credential contract 2.0.0. Authentication supplies the authoritative organization and broker actor. PostgreSQL locks the requested lease/job and repository quarantine scope and requires an active unexpired running lease, no cancellation request, exact runner/attempt/integration/repository/commit binding, a constant-time capability-digest match, fewer than 32 lease authorizations, fewer than four unresolved records for the exact authority, and no unresolved different authority for the same repository. Success returns lifecycle schema, non-secret credential ID, lease authorization expiry and conservative quarantine expiry. Separate strict endpoints append ISSUED or proven NOT_ISSUED, authorize cleanup by constant-time fingerprint comparison before provider egress, and append CLEANUP_CONFIRMED only after broker-owned revocation. Denial is generic and every decision is audited without capability or provider token.

Collector credential lifecycle 1.0.0 uses separate strict endpoints and migration 025. Authentication supplies the organization and broker actor; immutable server-selected collector authority supplies collector, run, integration, scope, asset, repository and ref. PostgreSQL locks the repository quarantine scope, requires one active unexpired collector run, permits at most four unresolved records for that exact run, and denies a different run while AUTHORIZED or ISSUED uncertainty remains before its quarantine time. Cleanup authorization constant-time matches broker, collector, non-secret credential ID and SHA3-384 fingerprint before provider egress. Only broker-owned closed provider cleanup may append CLEANUP_CONFIRMED. No route accepts or stores the provider token; it travels only over the separate authenticated collector-to-broker cleanup boundary.

ADR 0095 does not add a custody-profile API field. Existing lifecycle 1.0.0 unambiguously means the built `secret_free_expiry_quarantine_v1` behavior. The reserved `encrypted_revocation_custody_v1` profile must remain unselectable until a future contract version and migration bind an authenticated server-derived profile before provider issuance. Missing or legacy state cannot be interpreted as encrypted, and an unavailable encrypted adapter cannot downgrade to the current profile.

The runner heartbeats the lease using only `job_id`, `lease_attempt`, and bounded `ttl_seconds`; tenant, runner, server time, and lease ID authority come from authentication and the route. PostgreSQL locks the job and lease, validates the exact active attempt, and advances expiry without exceeding the job deadline. A pending administrator cancellation closes the lease and job atomically and returns `active:false`, `cancel_requested:true`, and `job_state:"CANCELLED"`. Heartbeats do not accept progress text, logs, findings, credentials, or arbitrary metadata.

Failure reports contain `report_id`, `job_id`, `lease_id`, `lease_attempt`, one reviewed stage, one reviewed code, and `retryable`. They deliberately have no free-text error field. The server-authored maximum-attempt policy determines `RETRY_QUEUED`, `FAILED`, or `DEAD_LETTERED`; a runner cannot choose its terminal state or retry limit. Each lease attempt has at most one immutable report, exact retries are idempotent, and tenant/runner/lease substitution fails before mutation.

The runner signs the same canonical claims with both private keys and sends schema 1.1.0 to `POST /v1/runner/results/hybrid`. Acceptance reloads the authoritative job, lease, exact public-key pair, cancellation intent, and any existing receipt; it verifies both signatures and all chronology, tenant, runner, version, target, ruleset, policy, and evidence bindings. A pending cancellation rejects new result acceptance. A new acceptance writes the complete signed submission, immutable envelope/report, signer-bound receipt, closed lease, terminal state, and audit event in one serializable transaction. Retrying the exact signed object returns the original receipt (irrelevant JSON whitespace is normalized by parsing). Reusing the idempotency key for a newly randomized ML-DSA signature or any other changed content is rejected.

Runner public-key registration accepts algorithm `Ed25519` with exactly 32 decoded bytes or `ML-DSA-65` with exactly 1,952 decoded bytes. Algorithm substitution, unsupported algorithms, malformed base64, wrong sizes, and private-key-sized values fail before storage. Key IDs are immutable: reuse returns stable HTTP `409`; rotate by registering a different key ID and then revoke the retired key. Revocation time is server-authored, organization/actor identity comes from the authenticated administrator, and repeated revocation returns the original timestamp without duplicating its audit event. Registration and revocation responses never echo public or private key material.

## Configuration

Migration 092 removes shared-runtime creation INSERT. Follow
[creation authority](CREATION_DATABASE_AUTHORITY.md) before API startup.
Automated tests provision disposable identities internally; normal startup
requires independently provisioned sources, with no app/admin fallback.

| Variable | Default | Meaning |
|---|---|---|
| `PQC_POSTGRES_APP_DSN` | required | Restricted runtime PostgreSQL connection |
| `PQC_POSTGRES_JOB_ISSUER_DSN` | required | Distinct restricted issuer LOGIN; fixed issuer role |
| `PQC_POSTGRES_RESULT_RECEIVER_DSN` | required | Another restricted receiver LOGIN; fixed receiver role |
| `PQC_API_CREDENTIALS_FILE` | required | Permission-restricted local credential configuration |
| `PQC_API_MTLS_IDENTITIES_FILE` | unset | Strict workload SPIFFE/fingerprint enrollment registry; enables mTLS when supplied with all TLS files |
| `PQC_API_TLS_CERT_FILE` | unset | Control-plane TLS certificate chain |
| `PQC_API_TLS_KEY_FILE` | unset | Private control-plane TLS key; must be a stable `0600` regular file |
| `PQC_API_TLS_CLIENT_CA_FILE` | unset | CA bundle used to verify runner and broker client certificates |
| `PQC_API_TLS_CLIENT_CRL_FILE` | unset | Optional current public PEM CRL; when set, new client-certificate connections fail closed on revoked serial, invalid issuer, expiry, or staleness |
| `PQC_API_LISTEN` | `127.0.0.1:8080` | HTTP listen address |
| `PQC_API_ALLOW_PLAINTEXT_NON_LOOPBACK` | `false` | Explicit trusted-proxy acknowledgement |
| `PQC_API_MAX_BODY_BYTES` | `2097152` | Request limit, constrained to 1 KiB–16 MiB |
| `PQC_API_RESULT_SCHEMA_VERSIONS` | `1.1.0,1.0.0` | Exact, unique current result versions only; a present empty value fails closed |
| `PQC_API_REPORT_SCHEMA_VERSIONS` | `1.5.0,1.4.0` | Exact, unique current report versions only; 1.6 needs result 1.1 and explicit operator opt-in, while 1.7 fails startup |
| `PQC_API_RUNNER_VERSIONS` | service version | One to eight distinct numeric `major.minor.patch` labels; lease/result compatibility, not binary attestation or mTLS authentication |
| `PQC_API_MAX_CLOCK_SKEW_SECONDS` | `30` | Runner clock allowance, constrained to 0–300 seconds |
| `PQC_API_MAX_JOB_ATTEMPTS` | `3` | Server-owned retry ceiling before a retryable classified failure is dead-lettered; constrained to 1–100 |

## Deliberate limitations

The long-running file-plan enrollment projector is an explicit evaluation adapter. It projects exact governed SPIFFE identities and public certificate fingerprints into the existing hot-reloaded registry, but it is not authenticated production enrollment administration and does not provide immutable audit or fleet rollout/revocation telemetry.

Static administrator/controller tokens, manual organization provisioning, administrator-triggered one-intent dispatch and one-transition lifecycle reconciliation, file-held GitHub webhook secrets, administrator-authenticated customer-attested imports, asset-specific policy binding, and exact-only asset-context reads are evaluation features. TLS 1.3 mTLS workload authentication, provider-neutral certificate/trust/enrollment hot reload, and the separate controller executable are implemented. The file adapters consume atomically replaced renewal material but still require an approved PKI/SPIFFE issuer and enrollment integration, non-exportable key delivery where required, identity rollout telemetry, and immutable audit. Minimal health/readiness and aggregate metrics exist, but they are not a complete authenticated observability system. Local tests keep the same schemas, authorization decisions, and PostgreSQL transactions while replacing production provider/key-custody edges with loopback mocks and generated certificates; see `LOCAL_AND_PRODUCTION_PROFILES.md`. Migrations 017 and 018 plus their Docker-local recovery and scheduled-lifecycle paths pass. ADR 0106 adds the first checked-in OpenAPI 3.1 browser contract for session/logout and bounded portfolio-summary/asset-list reads; remaining endpoint publication and authenticated integration are planned. Production hardening still includes approved OIDC/JWKS for users, immutable audit-safe logs and metrics, approved workload issuer/enrollment integration, complete OpenAPI coverage, recovery/query endpoints, restricted egress, signed controller/web images/packages, and live multi-replica HA/upgrade/recovery qualification. The browser UI must call this API through the same-origin BFF; it must never connect to PostgreSQL.
