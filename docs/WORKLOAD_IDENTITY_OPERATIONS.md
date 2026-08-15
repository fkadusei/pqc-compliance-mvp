# Workload identity operations

## Scope

The current slice provides portable mTLS authentication for runners and credential brokers. It protects control-plane transport with TLS 1.3 and derives organization, workload subject, principal type, and role from an enrolled certificate. It does not replace administrator OIDC, result-signing keys, GitHub App signing keys, or authorization checks inside PostgreSQL.

## Local verification without production

Run:

```bash
make test-workload-identity
```

The test suite generates an ephemeral local CA plus server and client certificates, performs a real mutual TLS 1.3 handshake, and discards all private material afterward. It also verifies role/tenant derivation, exact fingerprint enrollment, bearer rejection, wrong-purpose/expired/unverified certificate rejection, and worker/broker requests without an Authorization header. It needs no internet, public CA, cloud account, KMS, service mesh, or production database.

`make test-local` includes these tests as part of the complete cloud-free release gate.

## Identity contract

Runner URI SAN:

```text
spiffe://pqcscan.example/organizations/example-org/runners/runner-001
```

Credential-broker URI SAN:

```text
spiffe://pqcscan.example/organizations/example-org/credential-brokers/credential-broker-001
```

The certificate must have client-auth extended-key usage and exactly one URI SAN. DNS, IP, and email SANs are rejected for workload certificates. The identity registry additionally contains the lowercase SHA-384 fingerprint of the exact DER certificate. Roles are derived: runners receive only `runner`, and credential brokers receive only `credential-broker`.

To calculate the enrollment fingerprint with OpenSSL:

```bash
openssl x509 -in runner-certificate.pem -outform DER |
  openssl dgst -sha384 -r
```

Use the first 96-character lowercase hexadecimal value. Do not use a private-key fingerprint.

## Control-plane profile

Begin with `config/api-user-credentials.example.json` and `config/api-workload-identities.example.json`. Replace every placeholder. The static credential file must contain local administrator users only when mTLS workloads are enabled; static runner and broker credentials make startup fail.

Configure:

```text
PQC_API_MTLS_IDENTITIES_FILE
PQC_API_TLS_CERT_FILE
PQC_API_TLS_KEY_FILE
PQC_API_TLS_CLIENT_CA_FILE
```

All four are required together. The API uses TLS 1.3 and requests a verified client certificate. It permits a certificate-free connection only so the separate administrator authentication adapter can operate; every runner and broker route still requires an enrolled certificate.

## Worker and broker profiles

Use `config/worker.mtls.example.json` and `config/credential-broker.mtls.example.json`. Both set `authentication` to `mtls`, omit `token_file`, and provide:

- client certificate file;
- private key file;
- control-plane CA file; and
- exact TLS server name.

The client refuses plaintext, bearer fallback, ambient proxy routing, redirects, invalid server authority, TLS below 1.3, public/symlink private keys, and group/other-writable trust files.

## Rotation and revocation

For controlled overlap, enroll both old and new SHA-384 fingerprints under the same SPIFFE ID, deploy the new certificate, then remove the old enrollment and restart the API. Expired certificates fail even if still listed. Emergency revocation requires removing the fingerprint, restarting the API, and applying the PKI/provider incident process.

Automatic SVID renewal, hot registry reload, CRL/OCSP distribution, short-lived certificate issuance, non-exportable TLS private keys, and authenticated enrollment administration are still production follow-up work. Until those exist, protect the registry and PEM keys through the deployment platform's secret and configuration controls.
