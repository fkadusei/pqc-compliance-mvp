# ADR 0045: Portable mTLS workload identity

## Status

Accepted for the current unreleased development slice.

## Context

Development bearer files authenticate runners and credential brokers but remain replayable bearer secrets and do not prove possession of a workload-specific private key. Managed SaaS, customer-cloud, on-premises, and disconnected deployments need one portable transport identity contract that does not require a particular cloud identity provider. Local tests must exercise that contract without a production CA or service mesh.

## Decision

The control plane supports an optional mTLS workload authenticator for runner and credential-broker routes. When enabled, those routes reject bearer headers and require a TLS 1.3 connection with a client certificate verified against the configured client CA.

Each enrolled certificate has exactly one URI SAN using one of these forms:

```text
spiffe://<trust-domain>/organizations/<organization-id>/runners/<runner-id>
spiffe://<trust-domain>/organizations/<organization-id>/credential-brokers/<broker-id>
```

The control plane derives principal type and the single allowed role from the path. A strict registry binds the SPIFFE ID to the SHA-384 fingerprint of the exact DER certificate. Certificate validity, verified-chain presence, client-auth extended-key usage, the sole URI SAN, absence of DNS/IP/email SANs, trust domain, organization, subject, and fingerprint all fail closed. Multiple fingerprints may name one SPIFFE ID during a controlled rotation window. ADR 0046 supersedes the original restart-based rotation limitation with validated hot reload and request-time enrollment revocation.

The API directly serves TLS 1.3 when the workload registry, server certificate/key, and client CA are supplied together. Worker and broker `mtls` profiles require HTTPS, exact server-name/CA validation, and a client certificate/key. They forbid `token_file`, plaintext exceptions, proxy inheritance, redirects, and bearer headers. Existing `development_bearer` remains an explicitly named local adapter.

The certificate registry contains no private keys. Private TLS key files must be regular, stable, non-symlink files with mode `0600`; trust files must not be group/other writable. Generated-CA tests exercise a real TLS 1.3 handshake locally. Production certificate issuance, private-key delivery, renewal, and revocation remain the responsibility of an approved PKI or SPIFFE-compatible workload system.

## Consequences

- Possession of a bearer token no longer authenticates a runner or broker when mTLS is enabled.
- Tenant, subject, type, and role cannot be supplied in an HTTP body or header.
- The same identity contract works in cloud, on-premises, and disconnected deployments.
- Local tests need no public CA, cloud account, or production identity provider.
- Provider-neutral lifecycle managers now consume renewed material and enrollment changes without restart. The included file source still does not issue SVIDs or provide non-exportable TLS keys; ADR 0046 defines that boundary.
- Administrator authentication remains the separate development bearer/OIDC boundary; production OIDC/JWKS is still required.

## Rejected alternatives

- **Trust a reverse-proxy identity header:** unsafe without a complete authenticated proxy boundary and header stripping.
- **Reuse static bearer tokens in production:** replayable and not proof-of-possession.
- **Derive roles from arbitrary certificate fields:** permits certificate-controlled privilege selection.
- **Require one cloud workload identity product:** breaks portable on-premises and air-gapped deployments.
- **Accept any certificate signed by the CA:** makes every CA issuance implicitly authoritative for every organization and role.
