# ADR 0051: Fail-closed worker sandbox and egress baseline

- Status: accepted
- Date: 2026-08-15

## Context

The worker processes untrusted repository content and holds short-lived scan authority. In-process file, byte, runtime, and outbox limits do not contain a compromised parser, runtime, or provider library. The hardened Compose profile is useful for evaluation but does not express a production admission or network boundary. A generic manifest also cannot safely guess each customer's control-plane address, source provider, KMS, certificate authority, DNS, metadata, storage, or egress-gateway topology.

## Decision

Provide a Kubernetes baseline that is secure and deliberately non-runnable until site-specific dependencies are supplied. It requires the restricted Pod Security profile; non-root execution; runtime-default seccomp; an operator-provided `pqcscan-sandbox` RuntimeClass; read-only root; no privilege escalation, capabilities, host namespaces, host paths, ambient service-account token, checked-in Secret mount, or service links; explicit CPU, memory, ephemeral-storage, and workspace limits; memory-backed temporary workspaces and identity handoff; an operator-provided encrypted storage class for the durable outbox; and an immutable image digest. The selected RuntimeClass must supply the platform-specific process, syscall, and no-execute workspace-mount isolation that portable Pod fields cannot express.

Apply default-deny ingress and egress. The checked-in exception reaches only labelled PQCScan API pods on TCP 8443. Provider, KMS, certificate, identity, DNS, and metadata access remain denied until a reviewed deployment overlay narrows them for the selected environment. Standard NetworkPolicy is not treated as an FQDN or TLS-identity control; production qualification must combine CNI/firewall/egress-gateway enforcement with application-layer TLS, redirect, resource, and workload-identity checks.

Contract tests reject broad CIDRs, plaintext port 80, open selectors, mutable image tags, privilege escalation, host access, and removal of the core sandbox controls. The placeholder digest is intentionally unusable, so it cannot be mistaken for a published release.

## Consequences

The same security invariants can be carried into managed, BYOC, on-premises, and air-gapped Kubernetes profiles without embedding one provider topology in the scanner. A manifest cannot prove runtime enforcement, storage encryption, image signature policy, DNS control, or provider allowlisting; every target platform still requires admission and negative egress qualification. Image build/signing and concrete deployment overlays remain separate reviewed changes.
