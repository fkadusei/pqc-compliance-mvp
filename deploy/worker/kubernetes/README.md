# Restricted Kubernetes worker baseline

This directory is a fail-closed production sandbox baseline for one PQCScan worker. It supplements the worker's in-process quotas and authorization; it does not replace them.

The baseline enforces the restricted Pod Security profile, a non-root runtime, runtime-default seccomp, an operator-provided `pqcscan-sandbox` RuntimeClass, a read-only root filesystem, no privilege escalation, no Linux capabilities, no host namespaces or host mounts, explicit resource limits, memory-backed temporary workspaces and identity handoff, an encrypted-storage-class requirement for the durable outbox, an immutable image digest, keyless signature admission, and default-deny ingress and egress.

The sibling `../kubernetes-signature-admission` overlay adds a Sigstore `ClusterImagePolicy`. It admits only images from `ghcr.io/fkadusei/pqcscan-worker` signed by this repository's `release-worker-image.yml` workflow running from a strict semantic-version tag, under the exact GitHub Actions OIDC issuer and public Fulcio/Rekor trust path. The namespace is explicitly opted into policy-controller validation. The policy does not trust a wildcard subject, a second authority, a static pass, or an audit-only mode.

It intentionally permits only TCP 8443 to pods labelled as the PQCScan control plane. The placeholder image digest is non-runnable. The worker therefore fails closed until an operator:

1. replaces the placeholder with a digest independently verified through `deploy/release/verify-worker-image.sh` and retained by the signature-admission policy;
2. creates the `pqcscan-worker-registry` dockerconfigjson pull credential and `pqcscan-worker-config` ConfigMap, then adds the approved certificate enrollment or opaque TLS signer integration; the pull credential is consumed by Kubernetes and policy-controller for the private image/signature and is not mounted into the worker container, while the checked-in pod exposes only a private memory-backed identity handoff volume;
3. maps `pqcscan-sandbox` to an approved hardened runtime with process, syscall, mount (`noexec` workspace), and runtime policy;
4. provides an encrypted `pqcscan-encrypted` StorageClass with backup and retention policy;
5. labels the exact control-plane namespace `pqcscan.io/control-plane=true` and serves the API on TCP 8443; and
6. adds a reviewed site-specific egress policy for each required source provider, KMS, certificate authority, and identity endpoint.

Do not add `0.0.0.0/0`, `::/0`, host networking, a container socket, ambient proxy access, or unrestricted DNS. Standard Kubernetes NetworkPolicy cannot authenticate DNS names or completely prevent DNS tunnelling. Production provider access therefore needs an approved CNI/firewall/egress gateway capable of destination allowlisting, plus the worker's existing TLS name checks, redirect refusal, exact provider-resource binding, and workload identity. Keep DNS and metadata endpoints denied unless a reviewed adapter explicitly requires and constrains them.

Render locally without contacting a cluster:

```bash
kubectl kustomize deploy/worker/kubernetes
kubectl kustomize deploy/worker/kubernetes-signature-admission
make test-deployment-policy
```

## Signature admission prerequisites

Install a security-reviewed, digest-pinned Sigstore policy-controller release before applying the overlay. The controller is an independent privileged cluster component and is not installed by this repository. Its validating and mutating webhooks must use `failurePolicy: Fail`; its `config-policy-controller` ConfigMap must retain `no-match-policy: deny`; and only explicitly labelled namespaces should be in scope. Qualify controller availability, registry authentication, trust-root refresh, denial behavior, upgrades, and recovery in every target cluster.

The current public-trust profile requires outbound access from policy-controller to the private GHCR repository, Fulcio trust material, and Rekor verification material. The worker itself does not receive that egress. Air-gapped installations must replace the public endpoints with a separately reviewed `TrustRoot`, mirrored immutable image and signatures, and an offline transparency/inclusion-verification procedure; removing transparency verification is not an acceptable shortcut.

The worker Pod references the operator-created `pqcscan-worker-registry` pull secret because the development GHCR package is private. Do not commit this Secret. Rotate it, scope it read-only to the single package, and ensure policy-controller can use the PodSpec pull credential for the colocated signature. A production registry should prefer workload identity or an equally short-lived, read-only credential.

After installing and qualifying policy-controller, render and apply the overlay rather than the base:

```bash
kubectl kustomize deploy/worker/kubernetes-signature-admission
kubectl apply -k deploy/worker/kubernetes-signature-admission
```

An admission test must prove both directions: the exact independently verified signed digest is accepted, while an unsigned digest, a signature from a different workflow/repository/issuer, a mutable tag, and an unrelated image repository are rejected. Rendering or schema validation alone does not prove enforcement.

Applying these files unchanged is not a supported deployment: the image digest and site-specific dependencies are deliberately unresolved, and the policy-controller dependency is not bundled. Each managed, BYOC, on-premises, and air-gapped profile must retain the same security invariants and pass its own admission, network-denial, storage, shutdown, and recovery qualification before production use.
