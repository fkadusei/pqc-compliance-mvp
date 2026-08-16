# Repository collector operations

`pqcscan-collector` is a read-only, one-organization workload. It asks the control plane for one due target at a time, obtains a memory-only exact-scope credential from a separately authorized broker, reads the governed GitHub ref, submits normalized commit identity, and closes coverage.

Administrators inspect operations through the authenticated control plane, never through PostgreSQL. The aggregate telemetry route exposes only a fixed 24-hour count projection and allowlisted failure codes. Exact-run inspection exposes no asset, repository, scope, collector, provider response, credential, signature, path, source, or raw error. A recovery request is append-only and idempotent; it can create one fresh authority only when the source run failed and current governance is unchanged and not retired. Successful, authorized, expired-without-failure, already recovered, changed-scope, retired, or overlapping runs fail closed.

## Local evaluation

Build the process:

```bash
make build-collector
./bin/pqcscan-collector version
```

Start from `config/collector.example.json`. The control-plane token file must be private, regular, non-symlink, and absolute. `development_loopback` is permitted only for the local mock collector broker; it supplies no production peer authentication and must not be used on a non-loopback address.

The local control plane also needs one exact `repository-collector` credential from `config/api-credentials.example.json`, one administrator lifecycle configuration with `source_kind: repository-collector`, and a matching enabled dispatch configuration. The server, not the collector configuration or GitHub response, selects the asset, repository, ref, scope, and cadence.

## Production profile boundary

Use `config/collector.mtls.example.json` as the contract example. Production requires:

- an approved short-lived workload certificate with `spiffe://.../repository-collectors/{collector_id}`;
- exact control-plane and broker server SPIFFE pinning with TLS 1.3;
- a separately authenticated collector broker transport and peer identity;
- non-exportable GitHub App signing custody, restricted egress, signed packaging, and revocation telemetry;
- authenticated aggregate telemetry, HA, upgrade/recovery, and live provider denial/rotation qualification.

The current worker-only Unix credential-broker socket must not be broadened to admit collectors. No production collector broker package is qualified yet.

## Stored and prohibited data

PostgreSQL stores immutable organization/run/asset/integration/scope/repository/ref authority, times, closed coverage counts/codes, normalized observation state, and secret-free audit. It has no field for access tokens, App JWTs, provider payloads, clone URLs, source code, raw errors, or private-key bodies.

COMPLETE means the one authorized target produced one accepted normalized observation. FAILED uses a fixed code. Expired, failed, missing, stale, partial, or unknown evidence cannot become GREEN.
