# ADR 0070: Pinned local Secrets Store CSI core

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

The discovery Helm package accepts opaque `SecretProviderClass` names but deliberately does not install an issuer, CSI implementation, provider, certificate, private key, or Kubernetes Secret. A repeatable cloud-free environment is needed before an enrollment provider can be evaluated without confusing rendered packaging with live identity issuance.

## Decision

Install the upstream Secrets Store CSI Driver chart `1.6.0` only on the exact `docker-desktop` context. Download the chart over HTTPS, verify SHA-256 `63a35e803d78a07df990411fc2df66d1f9426ed4508cc5794b5b4f125bb50744`, use project-local Helm state, and deploy atomically into `kube-system`.

The local profile enables mounted-file rotation with a 30-second poll interval and disables Kubernetes Secret synchronization, provider health checks, Windows nodes, and provider token requests. Live verification requires every node DaemonSet instance, the CSI driver, and both provider-class CRDs, and rejects Secret-sync RBAC. No provider or `SecretProviderClass` is installed by this decision.

The driver is a privileged node component with kubelet host mounts and Kubernetes API RBAC. That authority is accepted only for the Docker Desktop evaluation profile. It is not application, tenant, run, or policy authority.

## Consequences

- The CSI core is reproducibly installed and locally qualified without creating certificate or private-key material.
- PQCScan cannot mount an identity until a separately reviewed provider and issuer are selected.
- Production profiles must independently pin and qualify driver and provider artifacts, platform RBAC, node privilege, issuer authentication, rotation, revocation, audit, upgrade, recovery, and supported operating systems.
- Certificate and key bodies remain outside PQCScan reports, logs, configuration, and persistence.

## Rejected alternatives

- Install an unpinned latest chart.
- Enable Kubernetes Secret synchronization for convenience.
- Treat service-account tokens or a provider-class name as PQCScan authorization.
- Install a provider or generate identities before its custody boundary is reviewed.
- Describe a healthy Docker Desktop DaemonSet as production qualification.
