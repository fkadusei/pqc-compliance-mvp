# ADR 0073: Pinned certificate approver policy

- **Status:** Accepted for local qualification
- **Date:** 2026-08-16

## Context

The role-bound CertificateRequestPolicy contract in ADR 0072 is inert until a policy controller evaluates requests. Installing the controller with default signer authority or treating an approved request as an issued identity would broaden authority and overstate the result. A compromised controller Pod must not claim the collector identity, and missing external signing custody must fail closed.

## Decision

Pin cert-manager approver-policy v0.27.0 and its chart archive SHA-256 in a Docker-Desktop-only installer. Run two replicas with a disruption budget and topology spread. Restrict controller signer authority to cert-manager namespaced Issuers and ClusterIssuers rather than the upstream all-signer default. Keep the external issuer and CA key outside this installation.

Qualify the policy with a disposable namespace and the current Helm chart. Submit a public PEM CSR while sending the generated ECDSA P-384 leaf key directly to `/dev/null`. Impersonate the chart-created controller ServiceAccount through Kubernetes API authentication: its exact controller URI must be Approved, while the same principal requesting the collector URI must be Denied. Because the external issuer does not exist, the approved request must contain no issued certificate. Remove all temporary requests, policy bindings, workloads, and namespace after the drill.

Approval does not select tenant, job, asset, target, policy, credential, or posture. Exact application enrollment, certificate-chain validation, fingerprint, role, organization, and server governance remain separate checks.

## Consequences

- Exact policy behavior and cross-role denial are locally qualified.
- Missing external signing authority produces no certificate and leaves workloads unavailable.
- No private-key body is stored, logged, transmitted, attached, or entered into the repository.
- This does not qualify external signer custody, trust distribution, issued workload identity, enrollment, renewal, revocation, outage recovery, OpenShift, or production deployment.

## Rejected alternatives

- Leave approver-policy with authority over every signer name.
- Re-enable cert-manager automatic approval.
- Use a Kubernetes Secret-backed CA issuer.
- Persist a generated test private key.
- Describe approval-only evidence as successful workload enrollment.
