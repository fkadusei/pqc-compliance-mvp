# ADR 0075: Collector broker workload packaging and split identities

- **Status:** Accepted as a render-qualified deployment contract
- **Date:** 2026-08-16

## Context

The collector broker is an independent TLS 1.3 process, but the discovery chart packaged only the controller and collector. The broker must authenticate collectors as a server and authenticate itself to the control plane as a client. It must not inherit the collector ServiceAccount, identity, network authority, or image.

## Decision

Package the broker as a third non-root, read-only discovery workload with a fixed repository, immutable digest, independent ServiceAccount, ConfigMap, disruption budget, topology spread, ClusterIP Service, and default-deny networking. Permit ingress only from the same release's collector Pods and control-plane egress only to the governed API selector. Provider egress remains denied until a site-specific reviewed policy is supplied.

In `certManagerCSI` mode, generate two independent fresh ECDSA P-384 PKCS#8 keys on the node. One certificate is server-auth-only for collector ingress and one is client-auth-only for control-plane egress; both carry the exact `credential-brokers` SPIFFE URI. The exact broker ServiceAccount alone may create and use the two distinct request policies. The application must still validate collector enrollment on ingress and exact control-plane identity on egress. Neither certificate grants tenant, run, repository, credential, policy, or posture authority.

The deployment contract does not add a GitHub App private-key mount. The current `development_rsa_file` signer remains evaluation-only, so the broker workload is not runnable as a production broker until a non-exportable signing-custody adapter and its exact egress are configured.

## Consequences

- Broker role confusion is closed at image, ServiceAccount, request-policy, network, and application layers.
- Split leaves preserve extended-key-usage least privilege and the control plane's rejection of over-broad client certificates.
- The external Vault development role and live drill do not yet permit or qualify the server-auth request.
- Image signing/admission, live CSI mount, enrollment synchronization, renewal, revocation consumption, signer recovery, App custody, HA, and provider egress remain open.

## Rejected alternatives

- Reuse the collector ServiceAccount or certificate.
- Give the broker an unbounded server certificate, DNS identity, bearer fallback, or Kubernetes API token.
- Mount a GitHub App private key through a ConfigMap or Kubernetes Secret.
- Claim render qualification as a live or production deployment.
