# ADR 0071: Node-generated workload certificate provider

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

PQCScan requires unique, short-lived TLS identities for controller, collector, broker, and worker roles. Returning a generated leaf private key from a remote secret engine would move that key across the network. A cert-manager CA issuer would keep its CA private key in a Kubernetes Secret. Neither is the preferred production direction.

## Decision

Use cert-manager CSI as the workload-certificate provider contract. The CSI node component generates each leaf key in node memory, sends only a certificate request to cert-manager, mounts the signed certificate and key directly into one Pod, renews them in place, and destroys them with the Pod. No Kubernetes Secret copy is created.

The controlled Docker Desktop foundation pins cert-manager `v1.20.3` and cert-manager CSI driver `v0.16.0` chart archives by SHA-256. It installs only on the exact local context, registers the CSI driver on every node, disables cert-manager automatic approval, and creates no Issuer, ClusterIssuer, Certificate, CertificateRequest, provider class, certificate, or private key.

The future signing authority must be an explicitly reviewed external issuer such as a Vault-compatible PKI signing endpoint. Its CA key remains behind that provider. An explicit approval policy must bind the issuer, namespace, service account, URI SAN shape, usages, duration, and role. Missing approval or issuer fails Pod startup closed. The SPIFFE URI is still authenticated against the server-side enrollment registry and never grants run, tenant, repository, policy, or posture authority by itself.

The existing Secrets Store CSI core remains a separate provider-neutral path for non-certificate mounted material. PQCScan workload leaf keys will not use a provider flow that exports them from a remote secret engine.

## Consequences

- The node-generated certificate-provider foundation is locally qualified without any issued identity material.
- Workload Pod specs and the strict Helm chart must gain a closed cert-manager CSI identity mode before live identities can be mounted.
- Production requires approved external issuer custody, explicit request approval, trust distribution, audit, renewal/revocation, outage, compromise, upgrade, recovery, and platform qualification.
- cert-manager and CSI are privileged cluster infrastructure and are not tenant or application authority.

## Rejected alternatives

- Return a generated leaf private key from Vault through Secrets Store CSI.
- Store the CA key in a Kubernetes Secret through the cert-manager CA issuer.
- Leave the default cert-manager request approver enabled.
- Permit workloads to choose arbitrary issuer, URI SAN, duration, or usages.
- Treat successful provider installation as workload enrollment or production qualification.
