# PQCScan worker signature admission

This overlay combines the restricted worker base with separate Sigstore `ClusterImagePolicy` resources for the scan worker and its local worker credential broker. It is deliberately separate from the controller installation so an organization can govern that privileged cluster component independently. The broker policy grants image admission only; it does not package the broker beside the worker, create its Unix socket, mount identity, grant KMS/GitHub egress, or issue credentials.

The policies accept only the fixed PQCScan worker, controller, and collector repositories signed by their exact release workflows under all of these constraints:

- exact GitHub Actions OIDC issuer;
- exact repository and workflow path;
- a strict `vMAJOR.MINOR.PATCH` tag identity;
- public Fulcio certificate trust;
- Rekor transparency-log verification; and
- enforcement, never warning or static bypass.

Cosign v3 represents this release signature as a Sigstore bundle attached through the OCI 1.1 referrers API. The policy therefore requires `signatureFormat: bundle` and the exact `https://sigstore.dev/cosign/sign/v1` predicate. It does not fall back to the older `sha256-<digest>.sig` tag convention.

The worker manifest independently requires an immutable SHA-256 digest. The future worker-broker package must do the same for `ghcr.io/fkadusei/pqcscan-credential-broker`. The policy-controller may resolve tags submitted through other PodSpecs, but checked-in PQCScan deployment contracts reject mutable references.

## Controller dependency

The locally qualified controller is policy-controller `v0.15.1` at multi-architecture image digest `ghcr.io/sigstore/policy-controller/policy-controller@sha256:0492bb264fb1d9bdc8e3f343ef542cc85b7dd7c7fd8d9524b453c2bd31a1d128`. Version `v0.15.0` upgraded policy-controller to Cosign v3; `v0.15.1` is the exact patch release exercised here. The live harness refuses any other controller image so an older controller cannot silently turn a format mismatch into a misleading `no signatures found` result.

The latest chart available during local qualification was `oci://ghcr.io/sigstore/helm-charts/policy-controller:0.10.6` at chart digest `sha256:5a4f8287d505a07d4c434aa400bf1785ec5cd88dbe3bce129dbbc3baa64b4f90`; it deploys the incompatible `v0.13.1` controller. It can provision an evaluation cluster, but it is not sufficient for this policy without replacing the webhook image with the qualified `v0.15.1` digest. The local qualification used:

```bash
kubectl -n cosign-system set image \
  deployment/policy-controller-webhook \
  policy-controller-webhook=ghcr.io/sigstore/policy-controller/policy-controller@sha256:0492bb264fb1d9bdc8e3f343ef542cc85b7dd7c7fd8d9524b453c2bd31a1d128
kubectl -n cosign-system rollout status \
  deployment/policy-controller-webhook \
  --timeout=180s
```

That image replacement is an evaluation procedure, not a production installation recipe. Production must use a complete controller distribution whose CRDs, RBAC, services, webhooks, trust configuration, and all images are reviewed together. Render it with `policy-controller-values.yaml`; inspect every image, RBAC rule, webhook selector, failure policy, capability, writable mount, and hook; and pin all artifacts. The older chart's deletion hook defaults to a mutable `cgr.dev/chainguard/kubectl:latest-dev` image, which remains prohibited without an immutable replacement. This repository does not package the controller itself.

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

The positive private-GHCR test needs a minimal Docker `config.json` containing exactly one inline `ghcr.io` auth entry with read-only access to the selected private repositories. Extra registries, top-level fields, credential-helper references, and empty auth entries are rejected. A Docker Desktop configuration that only names a platform credential helper is not sufficient because Kubernetes cannot invoke the host Keychain. The script reads the file into fixed-name Secrets inside a disposable namespace, never accepts a token argument, mounts no credential into a workload, and deletes the namespace on exit. Do not use a broad personal token; use a short-lived package-read credential and delete the local config afterward.

```bash
export PQC_SIGNATURE_TEST_DOCKER_CONFIG=/private/path/to/config.json
export PQC_SIGNATURE_TEST_IMAGE_REF='ghcr.io/fkadusei/pqcscan-worker@sha256:c9d77102ec25ed7aa8a0b40abff82dd6380acd122100032f39b225fa52ddcea2'
make test-kubernetes-signature-admission-live
```

Qualify the controller and collector together:

```bash
export PQC_SIGNATURE_TEST_DOCKER_CONFIG=/private/path/to/inline-config.json
export PQC_SIGNATURE_TEST_CONTROLLER_IMAGE_REF='ghcr.io/fkadusei/pqcscan-controller@sha256:24e98dcd21044bbf4e2ec09190673f7b7aaae0f2bbe121218afc2037e892831c'
export PQC_SIGNATURE_TEST_COLLECTOR_IMAGE_REF='ghcr.io/fkadusei/pqcscan-collector@sha256:ce50220ca032bf511d6068920fb6b3c2128c446b47ac8c2ba3a7ad0bd8934671'
make test-discovery-kubernetes-signature-admission-live
```

The live test requires the exact qualified policy-controller image and Ready bundle-format policies. Existing worker mode proves one private signed digest. After the worker credential-broker image is published, set `PQC_SIGNATURE_TEST_WORKER_BROKER_IMAGE_REF` with the worker reference to qualify the pair; a broker-only invocation is rejected. Discovery mode requires and admits controller, collector and collector-broker together. Every mode denies unavailable digests and an unrelated repository. The worker `v0.25.0` digest passed on 2026-08-15, and the three discovery `v0.38.0` digests passed on 2026-08-16 with per-role unavailable-digest denial. The worker credential-broker release/admission contract is built but no digest is published or admitted yet. These tests do not qualify workload execution, production availability, air-gap trust, registry mirroring, upgrades, or recovery.
