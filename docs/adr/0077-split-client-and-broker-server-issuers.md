# ADR 0077: Split client and broker-server workload issuers

## Status

Accepted for the locally qualified certificate-provider profile. Production qualification remains open.

## Context

The controller, collector, and broker outbound connections require client-authentication certificates. The broker's collector-facing listener requires a server-authentication certificate. A single cert-manager Issuer backed by one Vault role would make the external signing authority capable of both usages even though CertificateRequestPolicy narrows individual requests. That unnecessarily couples two trust purposes and increases the consequence of an approval-policy failure.

## Decision

The cert-manager CSI chart requires two distinct issuer names:

- `identity.certManager.issuerName` issues client-authentication leaves.
- `identity.certManager.brokerServerIssuerName` issues only the broker's server-authentication leaf.

Rendering fails closed if either name is absent or the names are equal. The broker server CSI volume and server-only CertificateRequestPolicy select only the server issuer; all client volumes and policies select only the client issuer.

The disposable local Vault profile uses separate PKI roles and signing paths. The client role has `client_flag=true` and `server_flag=false`. The broker-server role is restricted to credential-broker SPIFFE URIs and has `client_flag=false` and `server_flag=true`. The cert-manager authentication token may reach both reviewed paths, but neither Vault role can issue the other EKU. Exact namespace, ServiceAccount, URI, duration, algorithm, and usage approval remains enforced separately by approver-policy.

## Consequences

Operators must configure two independently reviewed Issuer objects. Existing cert-manager CSI values must add the broker server issuer name; there is no silent compatibility fallback. The chart cannot inspect a remote issuer's backing configuration, so deployment review must verify that the two Issuer names resolve to distinct, usage-constrained provider roles.

The live local drill now issues and verifies both a client leaf and a broker server leaf, checks public chain and purpose, retains CRL and signer-outage closure, and creates no Kubernetes Secret. Real application Pod mounts, enrollment synchronization, renewal, application revocation consumption, signer recovery, and production CA custody remain separate follow-up work.
