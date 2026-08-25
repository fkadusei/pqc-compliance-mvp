# GitHub credential broker operations

## Current scope

`pqcscan-credential-broker` is a separate process that converts a governed, active-lease repository credential request into a short-lived GitHub App installation token. It does not scan repositories, receive jobs, sign scan results, store tokens, or connect to PostgreSQL. It authenticates independently to the control plane, which performs the tenant-scoped PostgreSQL authorization. The scanner worker never reads the GitHub App private key.

GitHub requires RS256 for App JWT authentication; PQCScan results remain independently protected by the all-of `ML-DSA-65+Ed25519-v1` profile. `AppDigestSigner` exposes only its public RSA key and RS256 digest operation; the broker pins that public key and verifies every returned signature before using the JWT. The explicit `development_rsa_file` path remains evaluation-only. Broker schemas 4.0.0 and 5.0.0 and collector-broker schema 2.0.0 select `aws_kms_imported_rsa` with no file fallback. The exact qualification profile passes live KMS signing and one GitHub issue/list/revoke/deny positive path, but the deployed worker/broker identity, egress, rotation, outage and production profiles remain unqualified. See `SIGNING_CUSTODY.md`, ADR 0048, and ADR 0090.

## Build and configure

```bash
make build-credential-broker
./bin/pqcscan-credential-broker version
```

ADR 0096 adds the broker's role-specific OCI release and admission contract. Protected `v0.40.0` published command-capable `ghcr.io/fkadusei/pqcscan-credential-broker@sha256:3d2461f620d9f5cbd47877970eda640cc6864fc07747df5d02a1c35eac37afa2` from commit `111210b3…`; workflow and independent Cosign verification bound exact identity/claims and pair admission passed with worker digest `8eb06113…`. ADR 0100 and chart 0.4.1 now execute the pair in separate Deployments with independent CSI identities, internal Service and closed networking under evaluation controls. Cloud IAM/GitHub/KMS egress remains external.

ADR 0097 changes the Kubernetes direction from sidecar to a separate broker workload. `NewAuthenticatedBrokerHandler` plus `MTLSWorkerPeerAuthenticator` accepts only exact enrolled runner certificates before body reads and compares certificate tenant/runner with issuance authority. Worker schema 2.0.0 selects `mtls_http_v1`; broker schema 5.0.0 selects `mtls_tcp_v1`. The worker independently pins its runner SPIFFE identity and the broker server's CA, DNS and SPIFFE identity. Mixed legacy/new fields, implicit adapters, plaintext, bearer and cross-adapter fallback fail startup. Exact v0.40.0 released execution is locally qualified under ADR 0100. Source 0.41.0/chart 0.5.0 now form the unreleased ADR 0102 candidate for no-remount Kubernetes enrollment/CRL updates through exact contained atomic links.

ADR 0101 adds that projector in source:

```bash
pqcscan-enrollment-projector project-broker-trust \
  --plan /etc/pqcscan/broker-trust-projection-plan.json \
  --interval-seconds 30
```

The strict plan fixes the atomic public bundle, exact tenant/trust domain, generation floor, enrollment/optional CRL outputs, state and staleness. The projector accepts only runner enrollment, validates optional CA-signed CRL, publishes CRL before enrollment, persists SHA3-384 output integrity and withdraws terminal rollback/expiry/tampering. It receives no private-key mount or Kubernetes token. Use [broker trust bundle](schema/broker-trust-bundle.schema.json) and [projection plan](schema/broker-trust-projection-plan.schema.json) schemas. The command is not present in v0.40.0. Chart 0.5.0 deliberately does not add it as a third workload; its raw ConfigMap enrollment path is narrower and is not generation-bound bundle governance.

Create a dedicated private runtime directory for the socket and protect the GitHub-generated App private key. Same-user local development may use `0700`. Production should run the worker and broker as different non-root UIDs with one dedicated primary group used only for this socket; the directory is group-traverse-only and the broker creates the socket as `0660`:

```bash
mkdir -p .credential-broker-runtime
chmod 700 .credential-broker-runtime
chmod 600 /absolute/private/path/github-app-private-key.pem

# Production example after creating dedicated identities and group:
chgrp pqcscan-broker-access /run/pqcscan-credential-broker
chmod 710 /run/pqcscan-credential-broker
id -u pqcscan-worker
id -u pqcscan-credential-broker
id -g pqcscan-worker
id -g pqcscan-credential-broker
```

For same-host Unix operation, copy `config/credential-broker.example.json` outside source control, replace every placeholder, set `listen_socket` inside the private runtime directory, and protect the active configuration. Schema 4.0.0 requires `worker_peer_identity` with the exact worker UID and primary GID. The worker's schema-1 `credential_broker_socket` must name the same absolute socket, and `credential_broker_peer_identity` must contain the exact broker UID and primary GID. Numeric values are deployment inputs, not portable defaults: obtain them from the real runtime accounts or orchestrator security context. Missing fields, unknown adapters, mismatched peers, and platforms without supported peer-credential APIs fail closed.

For separate-workload mTLS operation, start from `config/credential-broker.worker-mtls.example.json` and `config/worker.github-broker-mtls.example.json`. Broker schema 5.0.0 uses one explicit IP/port, requires `allow_non_loopback: true` before binding beyond loopback, and separates server and control-plane-client certificate purposes. Worker schema 2.0.0 uses one explicit HTTPS origin and independently configures its runner-client SPIFFE ID and the expected broker-server SPIFFE ID. The broker's `workload_identity_file` must contain the exact public runner certificate fingerprint; `client_crl_file` is optional only where another approved revocation source is used. Configuration files contain paths and public identities, never certificate private-key bodies.

For AWS runtime custody, start from `config/credential-broker.mtls.example.json` or `config/collector-broker.mtls.example.json`. AWS mode contains only Region, immutable KMS key ARN, GitHub's base64 SHA-256 DER-SPKI fingerprint, and timeout. It forbids `development_key_file` and AWS credential fields. The key must be imported from the GitHub-generated key by a separate custodian; PQCScan never performs that ceremony. See [AWS KMS imported App operations](../deploy/aws-kms-github-app/README.md).

For separated production accounts, configure both processes with the same dedicated socket-access primary GID, but different UIDs. The example values use worker UID `10001`, broker UID `10002`, and shared GID `20000`. A local developer may use their own `id -u` and `id -g` values on both sides. Do not assume container image IDs equal host IDs when user namespaces are enabled; validate the IDs observed at the shared Unix-socket boundary.

Create a separate private control-plane bearer file for the broker principal; it must match a `credential-broker` principal with only the `credential-broker` role in the local API credential file. This static token is local/evaluation-only.

For workload-authenticated control-plane access, use `config/credential-broker.mtls.example.json`. The `mtls` profile requires an exact TLS server name/CA and broker certificate/key, forbids `token_file` and plaintext, sends no bearer header, and is accepted only when the certificate's enrolled SPIFFE identity derives the same organization and `credential-broker` role. See `WORKLOAD_IDENTITY_OPERATIONS.md`.

Each repository mapping requires:

- PQCScan's governed `integration_id` and `repository_id`;
- the GitHub App installation ID;
- GitHub's numeric repository ID.

Configure the GitHub App with repository Contents read permission and install it only on approved repositories. The broker independently narrows every token to one numeric repository ID and contents-read. It rejects response authority broader than contents-read plus GitHub's implicit metadata-read permission.

For GitHub.com use API version `2026-03-10`. For currently supported GitHub Enterprise Server deployments use `2022-11-28` and the instance's canonical `/api/v3` base URL. Only those reviewed versions are accepted.

Start the broker before the worker for either the matching Unix pair or matching mTLS pair:

```bash
./bin/pqcscan-credential-broker run --config /absolute/private/path/credential-broker.json
./bin/pqcscan-worker run --config /absolute/private/path/worker-github.json
```

## Audit and secrets

Worker and collector issuance now have separate append-only control-plane lifecycles. AUTHORIZED is written before the provider request; ISSUED adds only a SHA3-384 fingerprint and provider expiry before delivery. Cleanup requests carry the credential ID and memory-only token over the authenticated local broker boundary. The control plane obtains exact broker/workload fingerprint authorization before GitHub egress; the broker performs provider revocation itself, clears matching cache state, and appends CLEANUP_CONFIRMED. A different lease or collector run for the same governed repository is denied while uncertainty remains and recovers after confirmation or recorded provider expiry. Ambiguous provider responses stay quarantined; only a proven pre-provider stop may append NOT_ISSUED. Migrations 024 and 025 store no token, JWT, App key, capability, body, or raw error.

Successful deliveries emit a structured `repository_credential_issued` record containing provider, governed integration/repository IDs, organization, runner, job, lease, attempt, immutable commit, issuance time, and expiry. Treat this output as restricted operational metadata. It never contains the lease acquisition capability, control-plane bearer token, GitHub App JWT, installation token, private-key material, provider response body, or raw error.

The evaluation broker caches installation tokens only in memory and refreshes them before expiry. The collector returns its credential to the broker after exact ref I/O. The worker tracks up to four distinct credentials and returns all of them after commit/tree/blob acquisition, before scanning. Both brokers use fingerprint-preauthorized, cancellation-independent bounded cleanup and accept only 204/401/403; unresolved cleanup fails the operation. The broker may temporarily retain an unusable cached string, but committed terminal authority prevents reuse. Do not put the key, App JWT, or token in configuration, environment variables, logs, tickets, or fixtures.

ADR 0095 names this behavior `secret_free_expiry_quarantine_v1` and keeps it as the only built/default credential-recovery profile. `encrypted_revocation_custody_v1` is reserved and cannot be configured. A future implementation must obtain one immutable profile from authenticated control-plane governance, use a logically separate custody store and dedicated encryption profile, and fail closed without fallback. Current broker schemas, lifecycle 1.0.0, configuration examples and storage remain unchanged and contain no token/ciphertext field.

## Security boundary and limitations

- The same-host adapter listens only on a canonical Unix socket. It creates the socket as `0660`; the parent must be either same-user `0700` or group-traverse-only `0710`, and no “other” access is allowed. Existing paths are never replaced.
- Before HTTP reads any request bytes, the Unix adapter verifies the connecting worker's kernel-reported UID and primary GID. The worker performs the same check on the broker immediately after connecting and before sending authority. Both checks use the explicit `unix_peer_credentials_v1` adapter and return generic closed errors without observed IDs.
- The remote adapter listens only on one explicit IP/port through TLS 1.3. It accepts a request only after CA validation, exact enrolled runner certificate/SPIFFE/fingerprint validation and optional CRL enforcement. The worker independently validates its own configured runner certificate plus the broker's CA, DNS and exact server SPIFFE URI. Neither adapter can fall back to the other, plaintext or bearer authentication.
- Unix-socket access is only a transport boundary. Credential contract 2.0.0 also requires the exact organization, runner, job, lease, attempt, integration, repository, immutable commit, and opaque 256-bit acquisition capability.
- The control plane stores only the capability's SHA3-384 digest. It authorizes only the current active, unexpired, uncancelled running lease, limits each lease to 32 authorization decisions, and audits both success and denial without the capability.
- UID/GID authentication proves the operating-system account at the local kernel boundary, not an executable hash or human identity. Production same-host profiles must use dedicated worker and broker UIDs; sharing either account with unrelated processes expands the trusted peer set. Remote or cross-host profiles use the explicit mTLS schemas rather than forwarding the Unix socket.
- Windows runtime broker transport is not enabled yet. The project cross-compiles for Windows, but the local hop fails closed until the reviewed named-pipe and service-SID adapter in `WINDOWS_SUPPORT.md` is implemented and tested on Windows.
- The static bearer profile remains evaluation-only. The implemented mTLS profile independently authenticates broker-to-control-plane transport; Unix peer credentials authenticate the local worker-to-broker hop.
- The development RSA file is infrastructure authentication material, not target content. Target private-key bodies remain prohibited from scanner evidence and storage.
- GitHub requests require HTTPS outside explicit loopback tests, refuse redirects, use bounded timeouts/responses, and return only generic errors.
- Collector and worker broker-owned cleanup revoke every issued token on normal, failure and cancellation paths when the token-bearing processes remain available. SIGKILL, node loss or simultaneous workload/broker loss leaves a forced-RLS quarantine until confirmation or provider expiry. No secret-free record can actively revoke a lost token; encrypted broker persistence requires separate approval.
- The AWS KMS imported-key adapter and provider-neutral verified-signature boundary are implemented. The exact evaluation import, token lifecycle, governed collector migration-025 lifecycle and full worker migration-024 scan/acceptance pass live. ADR 0100 adds released-image local denial/recovery execution. Production still requires independent custody approval, managed workload authority, exact egress, provider cleanup/audit correlation, rotation/reimport and production-platform execution.

## Deterministic validation

Run `make test-credential-revocation` for cloud-free worker and collector issuance, pre-revocation authorization, provider cleanup, cache, ambiguity, substitution, cancellation and failure lifecycles. Add `make postgres-test` to exercise migrations 024 and 025, forced RLS, both four-record ceilings, cross-lease/run quarantine, expiry release and immutable audit against disposable PostgreSQL.

The default test suite uses a mock control plane, mock GitHub, generated local certificates, private Unix-socket servers and a generated-certificate mTLS command lifecycle; it needs no GitHub account, cloud account, production identity provider, or internet access. Run `make test-local`; `make test-signing-custody` checks pinned-key and invalid-provider-signature behavior; `make test-workload-identity` and `make test-certificate-lifecycle` run the focused TLS 1.3 identity, rotation and revocation suites. Tests verify mutual UID/GID peer acceptance, exact client/server SPIFFE pinning, substituted-peer/server rejection, mixed-adapter denial, connection recovery after denial, exact active-lease authority propagation, capability redaction, authorization denial, mTLS/bearer separation, JWT claims/signatures, private-key file safety, exact repository/permission requests, response-scope validation, lease-isolated cache/concurrency behavior, redirect refusal, request limits, fail-closed audit, and both Unix and mTLS worker-to-broker-to-provider contracts. `make postgres-test` adds the real local PostgreSQL/RLS/cancellation path. `make test-aws-kms-app-live` and `make test-github-app-live` are opt-in exact-profile gates and must never run in ordinary CI.
