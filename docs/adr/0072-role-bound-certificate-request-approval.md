# ADR 0072: Role-bound certificate request approval

## Status

Accepted for local contract qualification. External issuer custody and live identity issuance remain unqualified.

## Context

The cert-manager CSI foundation generates each workload leaf key on the node, but a compromised Pod must not be able to request another role, tenant, issuer, usage, or lifetime. Binding all CSI requests to the CSI driver ServiceAccount would erase the distinction between controller and collector authority.

## Decision

Enable cert-manager CSI token requests so each `CertificateRequest` is created as the mounting Pod's ServiceAccount. The discovery Helm chart provides a mutually exclusive `certManagerCSI` identity mode. It grants only the two chart-created ServiceAccounts permission to create namespaced CertificateRequests and binds each ServiceAccount to one distinct `CertificateRequestPolicy` through exact `use` RBAC.

Each policy selects one exact issuer and namespace and permits one exact role-specific SPIFFE URI. A CEL check also binds the URI to the authenticated request username. Requests are client-auth-only, non-CA, ECDSA P-384, PKCS#8, exactly one hour, renewed twenty minutes before expiry, and use a fresh key. The chart creates no issuer, trust bundle, Certificate, or Kubernetes Secret and is closed when issuer or organization identity is missing. OpenShift rendering is rejected until its file-ownership behavior is independently qualified.

The external signer remains operator-managed. Its CA key must remain behind the provider, and exact certificate fingerprint enrollment remains an independent application check. A certificate never selects organization, target, run, policy, credentials, or posture.

## Consequences

- Controller and collector requests cannot use each other's approval policy.
- Cluster-wide authenticated groups receive no certificate request or policy-use permission.
- Missing approver-policy, issuer, approval, trust, or enrollment keeps workloads unavailable.
- The former Secrets Store CSI mode remains available for provider-neutral non-certificate material.
- Live issuer integration, approver installation, denial audit, enrollment synchronization, renewal, revocation, recovery, OpenShift, and production qualification remain required.
