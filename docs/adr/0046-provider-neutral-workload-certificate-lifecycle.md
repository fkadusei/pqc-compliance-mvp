# ADR 0046: Provider-neutral workload-certificate lifecycle

## Status

Accepted for the current unreleased development slice.

## Context

ADR 0045 established exact certificate-bound mTLS workload identity, but its file material and enrollment registry required process restart. Large deployments need short-lived certificates, renewal before expiry, controlled overlap, bounded enrollment revocation without restart, and failure behavior that is consistent across SaaS, customer-cloud, on-premises, and disconnected installations. The core cannot depend on one cloud CA, service mesh, or proprietary secret store.

## Decision

Introduce two narrow provider-neutral source contracts:

- `transporttls.ConfigSource` returns one complete immutable TLS configuration containing the certificate and private-key pair plus trust roots.
- `controlplane.WorkloadIdentitySource` returns one complete immutable trust-domain and fingerprint-enrollment snapshot.

Lifecycle managers validate a replacement fully before publishing it under a mutex-protected snapshot. They periodically reload on demand, attempt refresh before certificate expiry, pin the workload SPIFFE identity and API trust domain, and keep the previous complete snapshot only within both its certificate lifetime and a bounded maximum-staleness interval. Invalid or unavailable refreshes never partially update active authority. Once those bounds are exceeded, operations fail closed.

The API selects current server certificate and client-CA material on every new TLS handshake. The worker and credential broker select current client certificate, private key, server CA, and server name for each new connection. Workload authorization reloads the fingerprint registry and evaluates it on every request, allowing removal or an empty registry to revoke authorization without restarting the API. Rotation overlap is represented by two distinct fingerprints for the same SPIFFE ID.

The first concrete adapters read stable permission-checked PEM and JSON files. External renewal agents must publish files by atomic replacement. Future SPIFFE, Vault, cloud private-CA, cert-manager, HSM, or platform-keystore adapters implement the same interfaces. The lifecycle manager coordinates consumption; it is not a certificate authority and does not invent or self-sign production identity.

Private keys are never written to PQCScan databases, reports, jobs, audit events, or logs. The file adapter briefly reads bounded PEM bytes, zeroes that byte buffer after parsing, and retains only the TLS key object required in process memory. Production profiles should use non-exportable custody where the selected TLS stack and provider support it.

## Consequences

- Certificate, trust-root, and enrollment changes no longer require API, worker, or broker restart.
- Renewal cannot silently change workload identity or trust domain.
- Partial file updates, malformed material, provider outages, and expiry have deterministic bounded behavior.
- File-backed deployments remain locally testable with generated short-lived CAs and no production dependency.
- Existing connections do not renegotiate automatically; new certificate and trust material is used on new connections, while registry fingerprint revocation is enforced on each HTTP request.
- Production still needs an approved issuer and enrollment adapter, rollout telemetry, immutable identity audit, compromise procedures, and non-exportable key custody.

## Rejected alternatives

- **Tie the core to one CA or service mesh:** prevents portable and disconnected deployments.
- **Reload certificate, key, CA, and enrollment independently:** permits mixed authority and partial-update failures.
- **Use stale material until certificate expiry without another bound:** hides a failed renewal system for too long.
- **Restart processes for every rotation or revocation:** creates avoidable availability and emergency-response risk.
- **Accept any certificate chaining to the client CA:** delegates tenant and role authorization to every CA issuance.
