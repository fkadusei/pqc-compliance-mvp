# GitHub credential broker operations

## Current scope

`pqcscan-credential-broker` is a separate evaluation process that converts a governed repository credential request into a short-lived GitHub App installation token. It does not scan repositories, receive jobs, sign scan results, store tokens, or connect to PostgreSQL. The scanner worker never reads the GitHub App private key.

The current `development_rsa_file` signer is deliberately not production custody. GitHub requires RS256 for App JWT authentication; PQCScan results remain independently protected by the all-of `ML-DSA-65+Ed25519-v1` profile. Production must replace the file signer through `AppDigestSigner` with a non-exportable KMS/HSM/Vault/platform-keystore implementation.

## Build and configure

```bash
make build-credential-broker
./bin/pqcscan-credential-broker version
```

Create a dedicated private runtime directory for the socket and protect the GitHub-generated App private key:

```bash
mkdir -p .credential-broker-runtime
chmod 700 .credential-broker-runtime
chmod 600 /absolute/private/path/github-app-private-key.pem
```

Copy `config/credential-broker.example.json` outside source control, replace every placeholder, set `listen_socket` inside the private runtime directory, and protect the active configuration. The worker's `credential_broker_socket` must name the same absolute socket.

Each repository mapping requires:

- PQCScan's governed `integration_id` and `repository_id`;
- the GitHub App installation ID;
- GitHub's numeric repository ID.

Configure the GitHub App with repository Contents read permission and install it only on approved repositories. The broker independently narrows every token to one numeric repository ID and contents-read. It rejects response authority broader than contents-read plus GitHub's implicit metadata-read permission.

For GitHub.com use API version `2026-03-10`. For currently supported GitHub Enterprise Server deployments use `2022-11-28` and the instance's canonical `/api/v3` base URL. Only those reviewed versions are accepted.

Start the broker before the worker:

```bash
./bin/pqcscan-credential-broker run --config /absolute/private/path/credential-broker.json
./bin/pqcscan-worker run --config /absolute/private/path/worker-github.json
```

## Audit and secrets

Successful deliveries emit a structured `repository_credential_issued` record containing provider, governed integration/repository IDs, issuance time, and expiry. Treat this output as restricted operational metadata. It never contains the GitHub App JWT, installation token, private-key material, provider response body, or raw error.

The evaluation broker caches installation tokens only in memory and refreshes them before expiry. Restart is required to rotate the development file key. Do not put the key, App JWT, or installation token in configuration, environment variables, command-line arguments, logs, tickets, or test fixtures.

## Security boundary and limitations

- The broker listens only on a private `0600` Unix socket whose parent is a private canonical directory. Existing paths are never replaced.
- The current socket boundary assumes the worker and broker use one dedicated operating-system identity. It is not a substitute for production workload identity or verified peer credentials.
- The development RSA file is infrastructure authentication material, not target content. Target private-key bodies remain prohibited from scanner evidence and storage.
- GitHub requests require HTTPS outside explicit loopback tests, refuse redirects, use bounded timeouts/responses, and return only generic errors.
- Production still requires non-exportable App signing, workload-authenticated broker access, restricted egress, immutable audit storage, key rotation/revocation operations, sandbox policy, signed images, and deployment packaging.

## Deterministic validation

The default test suite uses local mock GitHub and Unix-socket servers; it needs no GitHub account or internet access. Tests verify JWT claims/signatures, private-key file safety, exact repository/permission requests, response-scope validation, cache/concurrency behavior, redirect refusal, request limits, fail-closed audit, and the complete worker-to-broker-to-provider contract.
