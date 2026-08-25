# ADR 0097: Separate-workload worker credential-broker mTLS transport

## Status

Accepted as built and locally qualified through a generated-certificate command harness. Exact runner-role authentication, tenant/runner request binding, strict HTTPS client behavior, independent client and server SPIFFE pinning, cleanup pre-authentication, versioned no-fallback command schemas, a bounded TCP listener, hot reload and adversarial/race tests are implemented. ADR 0098 now supplies separately render-qualified Kubernetes Deployments, ServiceAccounts, internal Service, NetworkPolicies and three CSI identity handoffs. Managed IAM/keys/provider execution and released-image application execution remain open.

## Context

ADR 0047 authenticates a same-host worker and credential broker through kernel-reported Unix UID/GID plus a private socket. ADR 0096 now supplies separately signed and admitted worker and broker images. The next proposal was to place both images in one Kubernetes Pod as sidecars.

That layout does not preserve the intended enterprise boundary. Containers in one Pod share a network namespace, and standard Kubernetes NetworkPolicy selects Pods rather than individual containers. Cloud workload identity is also normally Pod or ServiceAccount scoped. A compromised scanner could therefore inherit the broker's GitHub/KMS network path or cloud role, while a shared role could combine result-signing and GitHub App-signing authority. Rendering two container names would not fix that authority collapse.

Defense, financial and regulated deployments require the worker and token/App-signing broker to remain separately isolatable. Kubernetes therefore needs a separate broker workload with its own ServiceAccount, workload certificate, cloud identity, egress and lifecycle. Cross-Pod communication cannot forward a Unix socket and must use mutually authenticated encrypted transport.

## Decision

Add a provider-neutral remote worker/broker transport contract while retaining the Unix contract for same-host profiles:

- `MTLSWorkerPeerAuthenticator` reuses the existing exact certificate fingerprint, SPIFFE, tenant and closed-role enrollment authority. It accepts only one `runner` principal and returns certificate-derived organization and runner IDs.
- `NewAuthenticatedBrokerHandler` requires that peer authenticator. It authenticates the TLS peer before reading request content or consuming concurrency capacity.
- For credential issuance, the handler compares the certificate-derived organization and runner with the immutable repository lease authority before control-plane redemption or provider access. Tenant or runner substitution returns a fixed denial.
- Cleanup requests are authenticated before the token body is read. Cleanup remains a revocation-only operation; the existing control-plane credential-ID/fingerprint authorization under the broker's tenant remains authoritative and provider cleanup cannot issue or expose a credential.
- `HTTPWorkerCredentialBroker` sends the existing strict repository request and cleanup contracts through an injected authenticated HTTP client. It requires HTTPS except explicit loopback tests, rejects userinfo/path/query/fragment authority, refuses redirects, bounds timeout/body/media, rejects unknown response fields and validates credential ID/token/expiry before use.
- `NewSPIFFELifecycleHTTPTransport` retains ordinary CA and exact DNS verification while independently pinning the broker server's one exact SPIFFE URI. The client lifecycle separately proves that the loaded client certificate is the configured runner SPIFFE identity before publication.
- Worker configuration schema 2.0.0 selects exactly one `unix_peer_credentials_v1` or `mtls_http_v1` credential-broker adapter. Broker schema 5.0.0 selects exactly one `unix_peer_credentials_v1` or `mtls_tcp_v1` listener. Legacy worker schema 1.0.0 and broker schema 4.0.0 remain accepted only as their original Unix contracts; new and legacy fields cannot be mixed.
- The mTLS command path loads complete rotating client/server certificates and trust, optionally enforces a public client CRL, refreshes the bounded enrollment registry, starts only on an explicit IP and port, requires an additional `allow_non_loopback` approval for non-loopback binding, and uses the authenticated handler. Configured mTLS cannot fall back to Unix, bearer or plaintext; Unix transport cannot silently become remote.

There is no automatic transport selection. Separate constructors and schema validators reject ambiguous, mixed, unknown or incomplete adapter fields before serving traffic or reaching a provider.

The scanner, repository target, provider event, browser and AI cannot select transport, peer identity, endpoint, tenant, runner or cleanup authority. The control plane continues to determine lease and lifecycle authority; transport authentication does not create jobs, policy, findings or readiness.

## Failure behavior

- Missing TLS state, unenrolled/revoked/expired certificate, wrong role, mixed roles, wrong tenant, wrong runner or workload-authenticator failure returns generic unauthenticated/not-authorized responses before issuer access.
- Remote plaintext, redirect, malformed/oversized response, unknown fields, invalid credential ID, unsafe token, bad expiry, cancellation or transport error fails closed without provider detail.
- Cleanup authentication failure occurs before token parsing or provider revocation and cannot leak the supplied token or peer error.
- Broker or control-plane unavailability cannot fall back to the local socket or another adapter.

## Deployment implications

The Kubernetes package creates a separate broker Deployment/ServiceAccount and internal TLS Service, not a sidecar. It mounts independent worker-client, broker-server and broker-control-plane-client CSI handoffs, preserves exact server DNS/SPIFFE configuration, and applies separate default-deny worker/broker policies. Provider-specific distinct cloud IAM plus GitHub/KMS egress remain external reviewed overlays; the broker Service is ClusterIP-only.

OpenShift can use platform-assigned UIDs because remote mTLS replaces the cross-Pod UID assertion. Same-host OpenShift/Windows transports remain separate work and cannot fall back from missing peer enforcement.

## Consequences

- Kubernetes can preserve network, workload-identity and KMS authority separation between scanner and broker.
- Same-host/on-premises deployments retain the smaller Unix-socket contract.
- The broker gains a second explicit transport boundary and therefore a larger configuration and qualification matrix.
- The remote broker is executable with local generated certificates and render-qualified as a separate workload, but remains unqualified as a released Kubernetes application until external identities, IAM, network enforcement and managed custody are exercised.
- No new cryptographic algorithm is introduced; the existing registered TLS/workload certificate profiles remain authoritative.

## Rejected alternatives

- Co-locate worker and broker in one Pod and rely on standard NetworkPolicy for container isolation.
- Give one Kubernetes ServiceAccount both result-signing and App-signing authority.
- Forward a Unix socket between Pods or nodes.
- Accept bearer authentication, plaintext cluster traffic or automatic Unix/mTLS fallback.
- Trust request organization/runner fields without certificate comparison.
- Treat image admission as workload identity or provider authority.
