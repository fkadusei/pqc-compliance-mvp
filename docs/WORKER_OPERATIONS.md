# Worker operations — first deployable slice

## What is implemented

`pqcscan-worker` is a separate long-running process around the tested worker library. It runs exactly one lease cycle at a time, retries a durable pending result before requesting new work, polls with bounded jitter, backs off after transient failures, stops after a configured consecutive-failure limit, and handles `SIGINT`/`SIGTERM` with a bounded graceful shutdown.

The first repository adapter is deliberately `local_git`: configuration maps a governed integration/repository ID to an existing local Git mirror or repository. A job cannot provide a path or URL. The adapter verifies the immutable hexadecimal commit, reads its Git tree and blobs directly without `.git`, and rejects links, submodules, devices, path traversal, oversized files, and oversized trees. Direct tree reading ensures repository-controlled `export-ignore` attributes cannot hide committed files. This supports local evaluation, on-premises mirrors, and air-gapped testing without introducing browser-controlled clone or ambient-provider-credential paths.

The first signing adapter is deliberately named `development_file`. It derives an ML-DSA-65 and Ed25519 pair from a private local seed file. That file is never included in a job, report, outbox record, log, or PostgreSQL. It is not a production key-custody design; production requires non-exportable KMS, HSM, Vault, or platform-keystore keys and workload identity or mTLS.

## Build

```bash
make build-worker
./bin/pqcscan-worker version
```

## Prepare private development state

Create one private parent directory and the worker-owned workspace/outbox directories:

```bash
mkdir -p .worker-state/workspaces .worker-state/outbox
chmod 700 .worker-state .worker-state/workspaces .worker-state/outbox
```

Generate a new bearer token and development-only hybrid signing seeds without putting either secret on the command line or overwriting an existing file:

```bash
./bin/pqcscan-worker init-development \
  --token-file .worker-token \
  --signing-file .worker-signing-keys.json \
  --ml-key-id ml-dev-001 \
  --ed-key-id ed-dev-001 \
  > .worker-public-keys.json
```

The output contains only public registration material. Register both public keys for the same organization and runner before trying to lease work. Keep `.worker-token` and `.worker-signing-keys.json` private and out of source control. The token must match a runner principal in the local API credential file.

Copy `config/worker.example.json` to `.worker-config.json`, replace every absolute placeholder, and set each `local_repositories` entry to the same governed `integration_id` and `repository_id` used by queued jobs. Protect the configuration from modification:

```bash
chmod 600 .worker-config.json .worker-token .worker-signing-keys.json
```

## Run

Start PostgreSQL, migrations, and `pqcscan-api` as documented in `POSTGRES_DEVELOPMENT.md` and `CONTROL_PLANE_API.md`, then start the worker:

```bash
./bin/pqcscan-worker run --config .worker-config.json
```

The process writes bounded JSON lifecycle events to standard output. Events contain only timestamps, stable event codes, job IDs after acceptance, retry state, error counts, and delays. Raw provider, transport, source, token, and signing errors are not logged. Operators should monitor:

- `worker_started` and `worker_stopped` for lifecycle;
- `queue_empty` for healthy idle polling;
- `result_accepted` for a new or duplicate accepted result;
- `cycle_failed` and `failure_limit_reached` for restart/alert decisions;
- `shutdown_started`, `shutdown_cancelled_active_job`, and `shutdown_timeout` for termination behavior.

Only one process may own a configured outbox. Use a distinct runner ID, credential pair, workspace root, and outbox per replica.

## Shutdown behavior

On `SIGINT` or `SIGTERM`, the worker leases no new job. An active lease cycle receives `shutdown_grace_seconds` to finish. After that, its context is cancelled and the process waits only `shutdown_abort_wait_seconds` more. This bounds shutdown without pretending an abandoned job succeeded. The already-persisted exact signed submission remains in the outbox and is retried first after restart.

## Security and current limitations

- HTTPS is mandatory except for an explicit loopback-only development exception.
- Token and development signing files must be private, bounded, regular, non-symlink files. The token is re-read per request for rotation.
- Workspace and outbox roots must be private, non-symlink directories.
- Ambient Git configuration/environment, prompts, redirects, job-provided URLs/paths, links, submodules, devices, and special tree entries fail closed.
- Source is removed before signing or uploading. The outbox contains the complete signed result, not source or private keys.
- Repository materialization is bounded to 200,000 entries, 100 MiB per file, and 1 GiB total. The scanner's lower evidence/file limits still apply after acquisition.
- Heartbeats, control-plane cancellation, explicit failed-job reporting, dead-letter handling, container sandbox/resource enforcement, production provider credentials, production workload identity, production key custody, and deployment packaging are the next P0 worker slice.
- Until those controls exist, this executable is suitable for local integration and controlled evaluation—not production remote scanning.
