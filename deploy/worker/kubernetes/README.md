# Restricted Kubernetes worker baseline

This directory is a fail-closed production sandbox baseline for one PQCScan worker. It supplements the worker's in-process quotas and authorization; it does not replace them.

The baseline enforces the restricted Pod Security profile, a non-root runtime, runtime-default seccomp, an operator-provided `pqcscan-sandbox` RuntimeClass, a read-only root filesystem, no privilege escalation, no Linux capabilities, no host namespaces or host mounts, explicit resource limits, memory-backed temporary workspaces and identity handoff, an encrypted-storage-class requirement for the durable outbox, an immutable image digest, and default-deny ingress and egress.

It intentionally permits only TCP 8443 to pods labelled as the PQCScan control plane. The placeholder image digest is non-runnable. The worker therefore fails closed until an operator:

1. replaces the placeholder with a digest independently verified through `deploy/release/verify-worker-image.sh` and, when implemented, the equivalent cluster admission policy;
2. creates the `pqcscan-worker-config` ConfigMap and adds the approved certificate enrollment or opaque TLS signer integration; the checked-in pod exposes only a private memory-backed handoff volume and does not mount a Kubernetes Secret;
3. maps `pqcscan-sandbox` to an approved hardened runtime with process, syscall, mount (`noexec` workspace), and runtime policy;
4. provides an encrypted `pqcscan-encrypted` StorageClass with backup and retention policy;
5. labels the exact control-plane namespace `pqcscan.io/control-plane=true` and serves the API on TCP 8443; and
6. adds a reviewed site-specific egress policy for each required source provider, KMS, certificate authority, and identity endpoint.

Do not add `0.0.0.0/0`, `::/0`, host networking, a container socket, ambient proxy access, or unrestricted DNS. Standard Kubernetes NetworkPolicy cannot authenticate DNS names or completely prevent DNS tunnelling. Production provider access therefore needs an approved CNI/firewall/egress gateway capable of destination allowlisting, plus the worker's existing TLS name checks, redirect refusal, exact provider-resource binding, and workload identity. Keep DNS and metadata endpoints denied unless a reviewed adapter explicitly requires and constrains them.

Render locally without contacting a cluster:

```bash
kubectl kustomize deploy/worker/kubernetes
make test-deployment-policy
```

Applying these files unchanged is not a supported deployment: the image digest and site-specific dependencies are deliberately unresolved. Each managed, BYOC, on-premises, and air-gapped profile must retain the same security invariants and pass its own admission, network-denial, storage, shutdown, and recovery qualification before production use.
