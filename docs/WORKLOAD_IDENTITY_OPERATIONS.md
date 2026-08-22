# Workload identity operations

## Scope

PQCScan uses portable TLS 1.3 mutual authentication for runners, credential brokers, and discovery controllers. The certificate identifies the organization and workload; PostgreSQL authorization still decides what that identity may do. This does not replace administrator OIDC, result-signing keys, GitHub App signing keys, or database authorization.

The certificate-lifecycle foundation can reload complete certificate, private-key, trust-bundle, and enrollment-registry snapshots without restarting the API, worker, or credential broker. `transporttls.ConfigSource` is provider neutral: a production adapter may obtain a renewed SVID from SPIRE, cert-manager, Vault, a cloud private CA, or an enterprise PKI. The included `FileClientSource` and `FileServerSource` only read atomically replaced files; they do not issue certificates.

The evaluation `pqcscan-enrollment-projector` closes the local public-certificate-to-registry gap without reading private keys. Begin with `config/workload-enrollment-plan.example.json`. The operator-governed plan names the trust domain, each exact SPIFFE identity, and one or two public-certificate paths for rotation overlap. Certificate content must confirm that authority and cannot choose a different tenant or role.

```bash
make build-enrollment-projector
./bin/pqcscan-enrollment-projector run \
  --plan config/workload-enrollment-plan.example.json \
  --output /run/pqcscan-api/workload-identities.json \
  --interval-seconds 30
```

The output uses the existing API schema and is published atomically with mode `0640`. The plan and output directory are deployment authority and must be writable only by their dedicated governance/projector boundary. The file plan is evaluation only; a production adapter still requires authenticated administration, immutable audit, bounded source-failure closure, revocation telemetry, and rollout status.

## Local verification without production

Run:

```bash
make test-certificate-lifecycle
make test-workload-identity
```

The tests generate short-lived Ed25519 local CAs and certificates in memory, perform real TLS 1.3 handshakes, rotate both certificates and trust roots, exercise overlapping enrollments and fingerprint removal without restart, simulate provider failure, and discard private material. They need no internet, cloud account, public CA, KMS, service mesh, or production database. `make test-local` remains the complete cloud-free release gate.

## Identity contract

Runner URI SAN:

```text
spiffe://pqcscan.example/organizations/example-org/runners/runner-001
```

Credential-broker URI SAN:

```text
spiffe://pqcscan.example/organizations/example-org/credential-brokers/credential-broker-001
```

Discovery controller:

```text
spiffe://pqcscan.example/organizations/example-org/discovery-controllers/discovery-controller-001
```

Repository collector:

```text
spiffe://pqcscan.example/organizations/example-org/repository-collectors/repository-collector-001
```

A workload certificate must have client-auth extended-key usage and exactly one canonical SPIFFE URI SAN. DNS, IP, and email SANs are rejected. The registry contains the lowercase SHA-384 fingerprint of the exact DER certificate. Roles are derived from the SPIFFE path: runners receive only `runner`, credential brokers receive only `credential-broker`, discovery controllers receive only `discovery-controller`, and repository collectors receive only `repository-collector`.

To calculate the enrollment fingerprint with OpenSSL:

```bash
openssl x509 -in runner-certificate.pem -outform DER |
  openssl dgst -sha384 -r
```

Use the first 96-character lowercase hexadecimal value. Do not use a private-key fingerprint.

## Control-plane profile

Begin with `config/api-user-credentials.example.json` and `config/api-workload-identities.example.json`. The static credential file may contain local administrator users only when mTLS workloads are enabled; any static runner, broker, controller, or collector credential makes startup fail.

Configure all four material paths together:

```text
PQC_API_MTLS_IDENTITIES_FILE
PQC_API_TLS_CERT_FILE
PQC_API_TLS_KEY_FILE
PQC_API_TLS_CLIENT_CA_FILE
PQC_API_TLS_CLIENT_CRL_FILE              optional public CRL; enables fail-closed client revocation checks
```

Lifecycle settings are optional and bounded:

```text
PQC_API_TLS_RELOAD_INTERVAL_SECONDS       default 30; 1..3600
PQC_API_TLS_REFRESH_BEFORE_SECONDS        default 300; 1..86400
PQC_API_TLS_MAX_STALENESS_SECONDS         default 120; 1..86400
```

The API requests a verified client certificate and chooses a complete current server TLS snapshot for each new handshake. Certificate-free TLS is permitted only because administrator authentication is a separate adapter; every runner, broker, controller, and collector workload route still requires a currently enrolled certificate.

When `PQC_API_TLS_CLIENT_CRL_FILE` is configured, publish exactly one current public PEM CRL by atomic rename. The CRL lifecycle uses the TLS reload and maximum-staleness bounds. It accepts a client only after normal chain verification, a CRL signature from an issuer in that verified chain, and a negative leaf-serial lookup. Wrong-issuer, malformed, expired, unavailable, or stale CRLs fail client-certificate handshakes closed after the bound. The collector broker exposes the same behavior through optional `server_tls.client_crl_file`. Existing connections do not renegotiate; operations must use bounded connection lifetimes and explicitly exercise fresh connections during compromise response.

## Worker and broker profiles

Use `config/worker.mtls.example.json`, `config/credential-broker.mtls.example.json`, `config/controller.mtls.example.json`, or a collector profile based on `config/collector.example.json`. Each production profile selects `mtls`, omits `token_file`, and provides the client certificate, private key, control-plane CA, exact TLS server name, exact expected server SPIFFE ID, and the three lifecycle timings.

The client reloads a complete validated snapshot before a new connection when the interval elapses or the certificate approaches expiry. The SPIFFE identity is pinned and cannot change during renewal. The client refuses plaintext, bearer fallback, ambient proxy routing, redirects, invalid server authority, TLS below 1.3, public/symlink private keys, group/other-writable trust files, wrong-purpose certificates, and incomplete renewal material.

## Safe rotation procedure

Use atomic replacement for each provider-managed file, never in-place partial writes. A file source constructs and publishes one complete in-memory snapshot, but several independent filesystem paths are not a transactional filesystem bundle. The lifecycle manager rejects a transient certificate/key mismatch and keeps the bounded prior snapshot.

1. Ask the approved issuer for a new short-lived certificate using the same SPIFFE ID.
2. If an issuing or server CA changes, first atomically publish a trust bundle containing both old and new roots. Keep both through the overlap window.
3. Add the new certificate fingerprint alongside the old fingerprint in a newly written registry file.
4. Atomically rename the registry file into place. The API discovers it during the next reload interval; an explicit in-process refresh is also available to an adapter.
5. Atomically replace the key file and then its matching certificate file. A refresh between those renames rejects the mismatch instead of publishing it.
6. Confirm the new identity can establish TLS and access only its expected routes.
7. Remove the old fingerprint with another atomic registry replacement, then remove the old trust root only after old connections are drained.
8. Confirm old-certificate requests receive `401 Unauthorized`; no API restart is required.

Existing TLS connections do not repeat the handshake. Enrollment is nevertheless checked on every workload HTTP request, so removing a fingerprint revokes authorization after registry refresh even on an already-open connection. A new client certificate or trust root takes effect on a new connection; operators should keep a bounded overlap and close or drain old connections as part of the rollout.

## Failure behavior

- A malformed, mismatched, wrong-identity, wrong-purpose, expired, or nearly expired refresh never replaces the current snapshot.
- A temporary provider or file-read failure may use the last complete snapshot only while its certificate remains valid and the configured maximum-staleness window has not elapsed.
- After certificate expiry or maximum staleness, new TLS or authentication operations fail closed.
- The trust domain is pinned at API startup and cannot change through a reload.
- An empty valid identity list is an intentional revoke-all state.
- Errors are generic and must not contain certificate bodies, private keys, paths, tokens, or provider responses.

## Private-key handling

Private keys are not added to jobs, reports, logs, audit events, SQLite, or PostgreSQL. The file adapter requires a regular non-symlink private-key file with owner-only permissions and zeroes the temporary PEM byte buffer after parsing. Parsed key objects necessarily remain in process memory for TLS use.

Production should prefer issuer adapters backed by non-exportable keys or platform workload identity. The current file adapter is suitable for local testing and controlled deployments where a secret-volume agent atomically refreshes files, but it is not proof of non-exportable custody.

## Remaining production work

This slice provides provider-neutral refresh and reload, overlap, public CRL consumption, revocation distribution from the local registry, bounded failure handling, and local tests. It does not provide an issuer, authenticated enrollment administration, monotonic authenticated CRL distribution, OCSP, fleet rollout status, key attestation, production compromise drills, or immutable identity audit. Those remain required production integrations and operational controls. Execute the future [workload PKI qualification runbook](qualification/WORKLOAD_PKI_QUALIFICATION.md) for each approved issuer/platform profile.
