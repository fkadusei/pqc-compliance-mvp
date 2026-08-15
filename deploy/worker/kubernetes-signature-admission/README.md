# PQCScan worker signature admission

This overlay combines the restricted worker base with a Sigstore `ClusterImagePolicy`. It is deliberately separate from the controller installation so an organization can govern that privileged cluster component independently.

The policy accepts only `ghcr.io/fkadusei/pqcscan-worker` images signed by the repository's release workflow under all of these constraints:

- exact GitHub Actions OIDC issuer;
- exact repository and workflow path;
- a strict `vMAJOR.MINOR.PATCH` tag identity;
- public Fulcio certificate trust;
- Rekor transparency-log verification; and
- enforcement, never warning or static bypass.

The worker manifest independently requires an immutable SHA-256 digest. The policy-controller may resolve tags submitted through other PodSpecs, but the checked-in PQCScan deployment contract rejects them.

## Controller dependency

The current locally reviewed chart is `oci://ghcr.io/sigstore/helm-charts/policy-controller:0.10.6` at chart digest `sha256:5a4f8287d505a07d4c434aa400bf1785ec5cd88dbe3bce129dbbc3baa64b4f90`. It deploys policy-controller `v0.13.1` by immutable image digest. Re-review those facts before every upgrade; a chart version alone is not sufficient provenance.

Render the chart with `policy-controller-values.yaml` and inspect every image, RBAC rule, webhook selector, failure policy, capability, writable mount, and hook before installation. The upstream chart's deletion hook currently defaults to a mutable `cgr.dev/chainguard/kubectl:latest-dev` image. Do not use that hook in production without a reviewed immutable replacement or patched chart. This repository therefore does not claim to package or qualify the controller itself.

The required behavior is:

- webhook `failurePolicy: Fail`;
- `config-policy-controller` has `no-match-policy: deny`;
- only namespaces labelled `policy.sigstore.dev/include=true` are in scope;
- at least two replicas and disruption testing for production;
- private-registry read authority is short-lived and scoped to the worker package; and
- trust-root refresh failure, registry failure, and controller loss deny new worker admission.

After the controller is installed, apply the policy and worker overlay:

```bash
kubectl apply -f deploy/worker/kubernetes-signature-admission/cluster-image-policy.yaml
kubectl apply -k deploy/worker/kubernetes-signature-admission
```

The base worker remains deliberately non-runnable until its zero digest, runtime, encrypted storage class, config, identity, and egress dependencies are supplied.

## Live local qualification

The positive private-GHCR test needs a Docker `config.json` containing read-only access to `ghcr.io/fkadusei/pqcscan-worker`. The script reads that file into a Secret inside a disposable namespace, never accepts a token argument, and deletes the namespace on exit. Do not use a broad personal token; use a short-lived package-read credential and delete the local config afterward.

```bash
export PQC_SIGNATURE_TEST_DOCKER_CONFIG=/private/path/to/config.json
export PQC_SIGNATURE_TEST_IMAGE_REF='ghcr.io/fkadusei/pqcscan-worker@sha256:c9d77102ec25ed7aa8a0b40abff82dd6380acd122100032f39b225fa52ddcea2'
make test-kubernetes-signature-admission-live
```

The live test requires an already healthy controller and Ready `pqcscan-worker-release-signature` policy. It proves that the selected signed digest is admitted and that an unrelated repository plus an unavailable digest in the trusted repository are denied. It does not qualify production availability, air-gap trust, registry mirroring, upgrades, or recovery.
