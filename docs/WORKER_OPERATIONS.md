# Worker operations — lease lifecycle evaluation

**Governed npm root-pair jobs (ADR 0229):** a job with schema 1.2 requires the exact policy-result and npm-comparison lease capabilities. The worker preflights its registered policy for report 1.6 before acquisition, reads only a contained regular root package.json/package-lock.json pair, signs the minimized comparison and policy result, and never falls back to 1.5. Missing/unsafe/over-limit/no-recognized-claim evidence produces a classified job failure and no signed result. UNKNOWN/CONFLICT stays in a partial report, not GREEN. This is locally qualified against synthetic PostgreSQL, not installed-package proof or production qualification.

## What is implemented

`pqcscan-worker` is a separate long-running process around the tested worker library. It runs exactly one lease cycle at a time, retries a durable pending result before requesting new work, renews active work through authenticated heartbeats, delivers control-plane cancellation, reports only closed failure classifications, polls with bounded jitter, backs off after transient infrastructure failures, stops after a configured consecutive-failure limit, and handles `SIGINT`/`SIGTERM` with a bounded graceful shutdown.

Two explicit repository adapters are available. `local_git` maps a governed integration/repository ID to an existing local Git mirror or repository. `github_api` maps the same governed IDs to an operator-approved GitHub owner/repository and reads the exact commit through GitHub's Git database API. A job cannot provide a path, URL, account, token, or permission. Both adapters reject links, submodules, devices, path traversal, oversized files, and oversized trees. The GitHub adapter rejects redirects and truncated/different provider objects, verifies each downloaded blob, and tracks at most four credential-ID/token pairs. After acquisition it returns each memory-only credential to the authenticated local broker. The control plane matches the secret-free fingerprint before the broker performs provider revocation and confirms migration-024 state. Unconfirmed cleanup fails acquisition and removes source before workspace inspection or scanning.

The GitHub worker configuration pins the broker's exact kernel-reported UID and primary GID. The broker independently pins the worker's identity, and both checks finish before HTTP authority is trusted. Same-user IDs support local tests. Production uses separate non-root UIDs plus one dedicated primary socket group; see `CREDENTIAL_BROKER_OPERATIONS.md`.

The local signing adapter is deliberately named `development_file`. It derives an ML-DSA-65 and Ed25519 pair from a private local seed file. That file is never included in a job, report, outbox record, log, or PostgreSQL, and it is not a production key-custody design. The production seam uses `ResultCustodyKey` handles and a `CustodyHybridSigner`: core code owns canonical claims, pins both public keys, and verifies every component before the outbox. The explicit `aws_kms` and `google_cloud_kms` worker-result adapters require exact immutable managed-key handles and have no file or cross-provider fallback. See `SIGNING_CUSTODY.md`.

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

Current source also provides the deployment-oriented initializer that a future matching image will use:

```bash
./bin/pqcscan-worker init-runtime \
  --workspace-directory /var/lib/pqcscan/workspaces/private \
  --outbox-directory /var/lib/pqcscan/outbox/private
```

It creates only the final leaves as the current process identity, requires exact mode `0700`, and refuses files, symlinks, duplicate/root/relative paths, wrong ownership or unsafe existing modes. It never chmods an existing path. Protected v0.41.0 and chart 0.5.1 invoke it from the exact worker image; the disposable local gate verifies successful same-UID initialization without the prior filesystem helper. See ADRs 0101 and 0102.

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

For local Git, copy `config/worker.example.json` to `.worker-config.json`, replace every absolute placeholder, and set each `local_repositories` entry to the same governed `integration_id` and `repository_id` used by queued jobs. Protect the configuration from modification:

```bash
chmod 600 .worker-config.json .worker-token .worker-signing-keys.json
```

For GitHub, begin with `config/worker.github.example.json`. The `repositories` list is operator controlled; a job/browser cannot supply path, URL, permission or provider authority. Every repository lease carries a one-time 256-bit acquisition capability that remains memory-only and exact-authority bound. The isolated broker redeems it before minting one repository contents-read token; the worker never reads the App private key. ADR 0096 supplies the role-specific release/admission boundary, and protected v0.41.0/chart 0.5.1 are the current exact pair. ADR 0102 locally executes that pair only against denial dependencies. External workload IAM, exact KMS/provider egress, provider cleanup and production execution remain follow-up work.

For Kubernetes and other multi-workload environments, ADR 0097 adds `HTTPWorkerCredentialBroker` instead of placing both processes in one Pod. Start from `config/worker.github-broker-mtls.example.json`, whose schema 2.0.0 selects only `mtls_http_v1`. It loads one exact runner client identity, verifies the broker CA and DNS name, independently pins the broker's exact SPIFFE URI, accepts no bearer token, requires HTTPS, refuses redirects and validates strict bounded responses. Legacy schema 1.0.0 remains Unix-only; new and legacy fields cannot be mixed and no adapter fallback exists. ADR 0100 locally qualifies the exact v0.40.0 pair with node-generated identities and denial-only dependencies. ADR 0102 prepares the matching 0.41 two-image runtime/trust path; publication, no-remount execution, custody/egress and production platform qualification remain open.

For workload-authenticated control-plane access, begin with `config/worker.mtls.example.json`. Its `mtls` mode requires HTTPS, an exact server name and CA, and a client certificate/key; it forbids `token_file`, plaintext exceptions, bearer headers, ambient proxy routing, and redirect following. The certificate SPIFFE ID must identify the same organization and runner configured for the workload. `make test-workload-identity` verifies this path with an ephemeral local CA. See `WORKLOAD_IDENTITY_OPERATIONS.md`.

For managed AWS result signing, begin with `config/worker.aws-kms.example.json`. Create two customer-managed `SIGN_VERIFY` KMS keys in the configured region: `ML_DSA_65` and `ECC_NIST_EDWARDS25519`. Register the public bytes printed or exported for those exact key versions under the matching `registered_key_id` values. Grant the worker workload role only `kms:DescribeKey`, `kms:GetPublicKey`, and `kms:Sign` on the two exact ARNs. Do not put AWS access keys in the worker JSON. Aliases, imported key material, disabled keys, wrong usage/spec/OID, and response substitution fail startup. This path can be built and tested locally without AWS; production qualification requires a separately authorized live test and operational review.

For managed Google Cloud result signing, begin with `config/worker.google-cloud-kms.example.json`. Configure one exact `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` CryptoKeyVersion and one exact `EC_SIGN_ED25519` CryptoKeyVersion, then register their public bytes under the matching runner-key IDs. Use Application Default Credentials backed by workload identity; do not download or reference a service-account key. The included Terraform qualification scaffold grants only metadata read, public-key view, and sign authority on the two keys. Versionless names, imported material, wrong purpose/state/algorithm/protection/format, checksum failure, and response substitution fail startup or signing. Local tests require no Google Cloud account; production qualification requires the explicit live gate and operational evidence in `GOOGLE_CLOUD_KMS_QUALIFICATION.md`.

## Run

Start PostgreSQL, migrations, and `pqcscan-api` as documented in `POSTGRES_DEVELOPMENT.md` and `CONTROL_PLANE_API.md`, then start the worker:

```bash
./bin/pqcscan-worker run --config .worker-config.json
```

The process writes bounded JSON lifecycle events to standard output. Events contain only timestamps, stable event codes, job IDs after acceptance, retry state, error counts, and delays. Raw provider, transport, source, token, and signing errors are not logged. Operators should monitor:

- `worker_started` and `worker_stopped` for lifecycle;
- `queue_empty` for healthy idle polling;
- `result_accepted` for a new or duplicate accepted result;
- `job_retry_queued`, `job_failed`, `job_dead_lettered`, and `job_cancelled` for server-recorded job dispositions;
- `cycle_failed` and `failure_limit_reached` for restart/alert decisions;
- `shutdown_started`, `shutdown_cancelled_active_job`, and `shutdown_timeout` for termination behavior.

Only one process may own a configured outbox. Use a distinct runner ID, credential pair, workspace root, and outbox per replica.

## Heartbeat, cancellation, and failure behavior

The worker sends an immediate heartbeat before acquisition and then every `heartbeat_interval_seconds` while acquiring, scanning, cleaning, signing, persisting, and uploading. The interval must be less than half `lease_ttl_seconds`; the example uses 60 seconds for a five-minute lease. Every heartbeat is bound to the authenticated organization/runner plus the exact job, lease, and attempt. Renewal is monotonic and can never move beyond the immutable job deadline.

An organization administrator may request cancellation through `POST /v1/scan-jobs/{job_id}/cancel`. A queued job becomes `CANCELLED` immediately. A running job records cancellation intent; its next heartbeat atomically closes the lease and moves the job to `CANCELLED`, then the worker cancels collection, cleans the workspace, and does not sign or upload a result. If the worker disappears, stale-lease reaping honors the recorded cancellation rather than requeueing the job.

Acquisition, scan, cleanup, result-construction, signing, and outbox failures are reported with a closed stage/code vocabulary and a server-authored time. There is no error-message, stack-trace, source-path, provider-response, or arbitrary-details field. The server closes the exact active lease in the same transaction as the failure record and job transition. Retryable attempts below `PQC_API_MAX_JOB_ATTEMPTS` return to `QUEUED`; exhausted retryable work becomes `DEAD_LETTERED`; non-retryable work becomes `FAILED`. Exact report retries return the original decision, while changed reuse and a second report for one lease attempt conflict.

An upload failure is different: the already hybrid-signed result remains in the private outbox and is retried exactly. Before retry, the worker heartbeats the original lease. Confirmed cancellation removes the now-invalid pending result. If the lease is already closed or the heartbeat fails, the worker still resubmits only the exact stored object: the closed lease may mean the server committed the prior upload but its response was lost, and the original durable receipt is the authoritative recovery signal. A changed object remains rejected.

## Resource policy and operational probes

The `resources` configuration is operator-owned and cannot be supplied by a job. It sets a cooperative wall-clock runtime, workspace file/directory/count/byte limits, and outbox file/total-byte limits below compiled hard ceilings. Both repository adapters bound tree metadata and enforce limits before reading immutable blobs; `WorkspaceAcquirer` independently walks every completed provider materialization before scanning. The outbox establishes total disk usage first and deserializes only the next result required by the one-job worker. Links, special files, quota excess, and inspection failures trigger cleanup and a closed failure path. Runtime exhaustion is reported only as `RESOURCE_GOVERNANCE/JOB_RUNTIME_EXCEEDED`; no local path or error text crosses the control-plane boundary. Every in-process adapter must honor cancellation; production deployment must additionally use an external container or workload deadline to terminate a faulty non-cooperative adapter.

The worker health listener exposes only `GET|HEAD /livez`, `/readyz`, and `/metrics`. Readiness starts false, becomes true when supervision starts, and becomes false during shutdown or terminal supervisor failure. Metrics use a fixed event vocabulary and aggregate counters only; they contain no tenant, asset, owner, repository, job, lease, credential, provider error, or arbitrary label. Non-loopback binding requires `health.allow_non_loopback:true` and an external network policy.

`deploy/worker/compose.yaml` is a hardened evaluation profile: non-root identity, read-only root filesystem, `no-new-privileges`, all capabilities dropped, bounded CPU/memory/PIDs, no-exec private tmpfs workspaces, explicit read-only configuration/credential/repository mounts, and a host-owned durable outbox. The binary supports mTLS, but this Compose profile does not provision or renew workload certificates, enforce egress allowlisting, encrypt outbox storage, sign images, or provide KMS/HSM result signing.

Validate and build this evaluation profile only after setting explicit absolute host paths. Running with the host user's numeric identity avoids creating outbox files owned by an unexpected account:

```bash
export PQC_WORKER_UID="$(id -u)"
export PQC_WORKER_GID="$(id -g)"
export PQC_WORKER_CONFIG_FILE="$PWD/config/worker.container.example.json"
export PQC_WORKER_PRIVATE_DIR="$PWD/.worker-private"
export PQC_WORKER_REPOSITORY_DIR="$PWD/.worker-repositories"
export PQC_WORKER_OUTBOX_DIR="$PWD/.worker-outbox"

docker compose -f deploy/worker/compose.yaml config --quiet
docker compose -f deploy/worker/compose.yaml build worker
```

Create the three private host directories first with mode `0700`; do not reuse the checked-in example as an active configuration until every placeholder and mounted path has been replaced. The Compose profile is an evaluation artifact and should not be treated as a production deployment manifest.

For Kubernetes, `deploy/worker/kubernetes` is a separate fail-closed sandbox baseline. It requires restricted Pod Security admission, an approved `pqcscan-sandbox` RuntimeClass, non-root/seccomp/read-only execution, bounded memory and ephemeral storage, a memory-backed source workspace, an operator-provided encrypted outbox StorageClass, an immutable image digest, and default-deny ingress/egress. Its only checked-in network exception is to exactly labelled PQCScan API pods on TCP 8443. The placeholder image cannot run, and provider, DNS, KMS, certificate, identity, and metadata access remain denied until reviewed site-specific overlays are added. Run `make test-deployment-policy` and read `deploy/worker/kubernetes/README.md`; do not interpret successful rendering as runtime or egress qualification.

`deploy/release` supplies separate worker and worker credential-broker image publication and independent verification profiles. Protected `v0.41.0` passed Linux AMD64/ARM64, SPDX 2.3/SLSA provenance, keyless workflow-bound signing and independent verification for worker digest `cf2ae750…` and broker digest `1b7b4bba…`; chart 0.5.1 pins both. Run `make test-local-released-worker-pair-live` only with a private one-host read-only GHCR Docker config path. Same-image init, no-remount enrollment/CRL changes, rollback closure and recovery pass locally. External IAM/egress, production platform qualification and independent approval remain separate gates. See [Helm packaging](../deploy/helm/README.md) and ADRs 0096–0102.

## Shutdown behavior

On `SIGINT` or `SIGTERM`, the worker leases no new job. An active lease cycle receives `shutdown_grace_seconds` to finish. After that, its context is cancelled and the process waits only `shutdown_abort_wait_seconds` more. This bounds shutdown without pretending an abandoned job succeeded. The already-persisted exact signed submission remains in the outbox and is retried first after restart.

## Security and current limitations

- HTTPS is mandatory except for an explicit loopback-only development exception.
- Token and development signing files must be private, bounded, regular, non-symlink files. The token is re-read per request for rotation.
- Workspace and outbox roots must be private, non-symlink directories.
- Ambient Git configuration/environment, prompts, redirects, job-provided URLs/paths, links, submodules, devices, and special tree entries fail closed.
- GitHub credentials come from either the explicit kernel-authenticated Unix adapter or the explicit mTLS broker adapter under the same closed `repository_contents:read` scope. Every request is additionally redeemed against the exact active lease capability; capabilities and tokens are memory-only and the worker never ingests a GitHub App private key. AUTHORIZED and ISSUED secret-free ledger events precede delivery. Success, failure and cancellation paths send all issued credential-ID/token pairs back to the same selected broker before scanning; the control plane pre-authorizes the fingerprint, the broker performs closed provider cleanup, and only then is CLEANUP_CONFIRMED appended. The exact authority has a four-record ceiling and the worker retries cleanup at most twice without changing adapters.
- GitHub owner/repository mappings are operator-owned, HTTPS is required outside explicit loopback testing, provider redirects are refused, and exact commit/tree/blob identities are verified under the same workspace quotas.
- Source is removed before signing or uploading. The outbox contains the complete signed result, not source or private keys.
- Repository and outbox ceilings are explicit operator policy below compiled hard limits; a second provider-independent workspace inspection prevents adapter bypass. The scanner's lower evidence/file limits still apply after acquisition.
- The hardened container and probes are evaluation controls, not a complete production sandbox. TLS 1.3 mTLS runner identity, certificate lifecycle, the GitHub adapter, broker client, isolated token issuer, verified provider-neutral signing-custody contracts, AWS plus Google Cloud KMS worker-result adapters, a signed development worker image, local fail-closed Cosign v3 bundle admission, and split Kubernetes/OpenShift-compatible Helm packaging are implemented. Live provider qualifications, concrete non-exportable broker/TLS and portable on-premises result adapters, restricted egress, immutable audit correlation, production controller/air-gap qualification, and live platform/runtime/egress qualification remain P0.
- Crash-time active revocation cannot be guaranteed after both worker and broker lose the token. Migration 024 now quarantines a different lease for the repository until cleanup confirmation or provider expiry, but its fingerprint cannot authenticate GitHub revocation; encrypted broker custody would require separate approval under ADRs 0092 and 0093.
- Until those controls exist, this executable is suitable for local integration and controlled evaluation—not production remote scanning. `make test-local` validates the cloud-free path; `make test-github-worker-live` is the exact opt-in provider gate; see `LOCAL_AND_PRODUCTION_PROFILES.md`.
