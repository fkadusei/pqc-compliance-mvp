# ADR 0083: Application-visible client-certificate revocation

## Status

Accepted for the Docker Desktop evaluation profile on 2026-08-16.

## Context

Short-lived CSI certificates and exact enrollment removal limit authority, but neither proves that a running TLS server consumes CA revocation before certificate expiry. The control-plane API and collector broker must reject a compromised client identity on new connections without receiving private keys, depending on one CA product, or treating certificate content as tenant or role authority.

## Decision

Add a provider-neutral `transporttls.RevocationSource` and an atomic `RevocationManager` beside the existing certificate lifecycle. The first adapter reads one bounded, stable public PEM CRL. A replacement is published only when its structure, signature algorithm, CRL number, `ThisUpdate`, and `NextUpdate` are valid. CRL number and update time cannot move backward, and changed content cannot reuse the current number. A failed refresh may retain the previous list only inside both its `NextUpdate` and a configured maximum-staleness bound; after either bound, client-certificate handshakes fail closed.

When explicitly configured, the API and broker apply the current CRL after normal Go TLS chain verification on every new connection presenting a client certificate. The CRL must be signed by an issuer in that verified chain, and the presented leaf serial must not appear in the list. Certificate-free health and readiness connections remain possible; HTTP workload authorization still denies unauthenticated workload routes. Exact enrollment, SPIFFE role binding, and request authorization remain independent checks and cannot be derived from the CRL.

The local Vault drill loads one current collector certificate into two in-Pod probe processes, revokes that exact public serial, atomically refreshes the public CRL for the API and broker, and requires both new handshakes to fail while the separately enrolled controller continues. Workload private keys never leave the Pod and no Kubernetes Secret is created.

## Consequences

- Certificate rotation, exact enrollment, and CA revocation remain separate, composable controls.
- Invalid, wrong-issuer, unavailable, expired, or stale CRLs do not silently disable revocation checking.
- Existing TLS connections are not retroactively terminated; callers must establish fresh connections and bounded connection lifetimes remain an operational requirement.
- The file adapter and disposable Vault are evaluation-only. Production still requires authenticated revocation publication, telemetry, immutable audit correlation, compromise procedures, and qualified CA/platform recovery.
- This slice does not add OCSP, delta CRLs, server-certificate revocation checking by clients, or certificate-controlled authorization.

## Rejected alternatives

- **Enrollment removal alone:** request authorization can revoke a fingerprint, but it does not prove TLS-layer CA revocation consumption at every server.
- **Trust any syntactically valid CRL:** permits an unrelated issuer to revoke or authorize identities.
- **Use stale CRLs until `NextUpdate` regardless of provider health:** can hide a broken revocation distribution path for too long.
- **Disable normal chain verification and replace it with a callback:** risks bypassing established TLS validation.
- **Bind the core directly to Vault:** breaks managed-cloud, on-premises, and disconnected provider neutrality.
