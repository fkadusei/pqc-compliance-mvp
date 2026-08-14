# Authenticated control-plane API development

Version 0.24 adds the first executable HTTP boundary over the PostgreSQL control-plane repository. It is intentionally an API/runner foundation, not the future browser dashboard and not a production identity provider.

## Security boundary

- The authenticated principal supplies `organization_id`, subject, principal type, and roles. Request bodies cannot select an organization or `requested_by` actor.
- Organization administrators can govern assets, create jobs, and register runner public keys. Runner principals can lease jobs and submit results. The roles are not interchangeable.
- Job creation reloads the governed asset and owner from PostgreSQL; clients cannot replace that immutable snapshot in a job request.
- Organization provisioning, asset updates, job creation, runner-key registration, leasing, and result acceptance write actor-bound audit events in the same transaction as their state change.
- Runner ID comes from the authenticated runner subject. A result whose signed envelope names another tenant or runner is rejected before storage.
- PostgreSQL row-level security remains defense in depth. The API authorization decision is the primary tenant boundary.
- JSON bodies are strict and bounded. Unknown fields, trailing JSON values, unsupported media types, and oversized requests fail closed.
- Result content still requires the v1 signed Ed25519 submission and active lease. Transport authentication does not replace content authentication.
- Private runner keys are never accepted. The key registration endpoint accepts only a public Ed25519 or ML-DSA-65 key whose decoded size matches its declared algorithm.

Every response is `application/json` except an empty `204` lease response. Errors have a stable `error.code`, a generic message, and `request_id`. Responses use `Cache-Control: no-store`, a restrictive content security policy, and `X-Content-Type-Options: nosniff`.

## Local development authentication

The included static bearer authenticator is only a development/test adapter. It hashes configured tokens immediately and never retains plaintext tokens after startup. Tokens must contain 32–4096 non-whitespace characters. The credential file must be a regular file with mode `0600` on Unix-like systems and is excluded from Git by the recommended `.api-credentials.json` name.

Production profiles must replace this adapter with:

- OIDC validation for administrators, including issuer, audience, expiry, organization, subject, and role claims;
- mTLS or platform workload identity for runners, bound to the registered runner identity; and
- TLS at the service or a trusted ingress/service-mesh boundary.

The service binds to `127.0.0.1:8080` by default. A non-loopback plaintext listener requires the explicit `PQC_API_ALLOW_PLAINTEXT_NON_LOOPBACK=true` acknowledgement and is appropriate only behind a trusted TLS-terminating network boundary.

## Start locally

Complete the PostgreSQL setup in `POSTGRES_DEVELOPMENT.md`, then run:

```bash
cp config/api-credentials.example.json .api-credentials.json
chmod 600 .api-credentials.json
# Replace both example tokens with different random values.

set -a
source .env
set +a

export PQC_POSTGRES_ADMIN_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=$PQC_POSTGRES_ADMIN_USER password=$PQC_POSTGRES_ADMIN_PASSWORD sslmode=disable"
export PQC_POSTGRES_APP_DSN="host=127.0.0.1 port=$PQC_POSTGRES_PORT dbname=$PQC_POSTGRES_DB user=pqcscan_app password=$PQC_POSTGRES_APP_PASSWORD sslmode=disable"
export PQC_API_CREDENTIALS_FILE=.api-credentials.json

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
| `PUT /v1/assets/{asset_id}` | Organization administrator | Create/update governed asset and person owner |
| `POST /v1/scan-jobs` | Organization administrator | Create a server-authored immutable queued job from a governed asset |
| `POST /v1/runners/{runner_id}/keys` | Organization administrator | Register one Ed25519 or ML-DSA-65 public verification key |
| `POST /v1/runners/{runner_id}/keys/{key_id}/revoke` | Organization administrator | Idempotently revoke one registered public key; body must be `{}` |
| `POST /v1/runner/leases` | Runner | Lease the oldest compatible job for the authenticated runner |
| `POST /v1/runner/results` | Runner | Verify and atomically accept a signed result submission |

`POST /v1/scan-jobs` intentionally omits `organization_id`, `job_id`, `requested_at`, `requested_by`, and the asset/owner snapshot. The server supplies those fields. `POST /v1/runner/leases` intentionally omits `organization_id` and `runner_id`.

Runner public-key registration accepts algorithm `Ed25519` with exactly 32 decoded bytes or `ML-DSA-65` with exactly 1,952 decoded bytes. Algorithm substitution, unsupported algorithms, malformed base64, wrong sizes, and private-key-sized values fail before storage. Key IDs are immutable: reuse returns stable HTTP `409`; rotate by registering a different key ID and then revoke the retired key. Revocation time is server-authored, organization/actor identity comes from the authenticated administrator, and repeated revocation returns the original timestamp without duplicating its audit event. Registration and revocation responses never echo public or private key material.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PQC_POSTGRES_APP_DSN` | required | Restricted runtime PostgreSQL connection |
| `PQC_API_CREDENTIALS_FILE` | required | Permission-restricted local credential configuration |
| `PQC_API_LISTEN` | `127.0.0.1:8080` | HTTP listen address |
| `PQC_API_ALLOW_PLAINTEXT_NON_LOOPBACK` | `false` | Explicit trusted-proxy acknowledgement |
| `PQC_API_MAX_BODY_BYTES` | `2097152` | Request limit, constrained to 1 KiB–16 MiB |
| `PQC_API_RESULT_SCHEMA_VERSIONS` | current | Comma-separated accepted result envelope versions |
| `PQC_API_REPORT_SCHEMA_VERSIONS` | `1.4.0` | Comma-separated accepted report versions |
| `PQC_API_RUNNER_VERSIONS` | service version | Comma-separated accepted runner versions |
| `PQC_API_MAX_CLOCK_SKEW_SECONDS` | `30` | Runner clock allowance, constrained to 0–300 seconds |

## Deliberate limitations

Static tokens, manual organization provisioning, and externally terminated TLS are evaluation features. The next production-hardening steps are OIDC/JWKS validation, workload identity or mTLS, credential rotation/revocation, rate limiting, structured audit-safe logs and metrics, readiness checks, OpenAPI publication, cancellation/list/query endpoints, and a deployable worker. The browser UI must call this API; it must never connect to PostgreSQL.
