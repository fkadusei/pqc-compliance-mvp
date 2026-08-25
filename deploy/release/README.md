# Signed workload image releases

The worker keeps its existing release identity. A separate closed release matrix publishes `pqcscan-controller`, `pqcscan-collector`, and `pqcscan-collector-broker` from the same approved version tags, using fixed role Dockerfiles and repositories. Each discovery role receives its own immutable digest, SBOM, provenance, and signed `pqcscan.workload.role` claim so admission cannot silently broaden or swap workload authority.

The first discovery release completed from `v0.31.0` at commit `c97b15dd95e425a83f8511598a2d57cf9786eb86`:

```text
Controller: ghcr.io/fkadusei/pqcscan-controller@sha256:24e98dcd21044bbf4e2ec09190673f7b7aaae0f2bbe121218afc2037e892831c
Collector:  ghcr.io/fkadusei/pqcscan-collector@sha256:ce50220ca032bf511d6068920fb6b3c2128c446b47ac8c2ba3a7ad0bd8934671
```

Both workflow jobs and a separate local Cosign v3.1.3 run verified the exact digest, source, commit, tag, workflow identity, workload role, transparency-log inclusion, and trusted certificate chain. These are development release artifacts, not live admission or runtime qualification.

PQCScan publishes the worker as a multi-architecture OCI image only from version tags already contained in `main`. The release workflow builds Linux AMD64 and ARM64 images, attaches an SPDX SBOM and maximum BuildKit provenance, pushes the manifest list to GHCR, signs its exact digest with short-lived GitHub Actions OIDC authority, and immediately verifies the digest, workflow identity, tag ref, repository, and source commit.

The separate worker credential broker has its own fixed repository, Dockerfile and release identity: `ghcr.io/fkadusei/pqcscan-credential-broker`, `deploy/worker-broker/Dockerfile`, and `release-worker-broker-image.yml`. It uses the same protected `worker-image-release` tag environment but receives a distinct signed `credential-broker` role claim and independent verifier. It cannot be admitted under the worker or collector-broker repository/workflow identity.

## Verified v0.40.0 command-capable worker pair

Protected tag `v0.40.0` at commit `111210b3a8cebe138e3be428abb6f5626557232c` published:

```text
Worker:            ghcr.io/fkadusei/pqcscan-worker@sha256:8eb06113d45159034d290f4dcbd4e4c99f8a133d58b6435fd2fdb21eed96147b
Credential broker: ghcr.io/fkadusei/pqcscan-credential-broker@sha256:3d2461f620d9f5cbd47877970eda640cc6864fc07747df5d02a1c35eac37afa2
```

Runs `32884447446` and `32884447410` built, attested, keyless-signed and workflow-verified the pair. Independent Cosign v3.1.3 verification bound each exact digest to source, commit, release ref, trusted certificate chain and offline transparency inclusion; the broker also bound `credential-broker` role. Registry inspection found Linux AMD64/ARM64 manifests, one attestation manifest per platform, two SPDX 2.3 documents and SLSA BuildKit provenance with the exact workflow-run builder IDs. Docker Desktop server-side pair admission accepted both exact digests and rejected both unavailable substitutions plus an unrelated repository. Temporary registry credentials and test namespace were removed. This is development release and local provenance-admission evidence, not application execution or production qualification.

## Verified v0.39.0 development release

Tag `v0.39.0` at commit `cc8cf6d2585396ceda36163f60820e17869cebcd` published:

```text
Worker:            ghcr.io/fkadusei/pqcscan-worker@sha256:c054ba49dc11ca3943a7d885e49b9e4ce09d027310c63dcfb3e4d9c2f699d74e
Credential broker: ghcr.io/fkadusei/pqcscan-credential-broker@sha256:ca906c58f86f5700c3fa5ca72712db3bd0d0baa3938c0d0761eda535238f40b0
Controller:        ghcr.io/fkadusei/pqcscan-controller@sha256:6358581a103a357b376975f1bb851882138944744d606b907751791ad4441a2b
Collector:         ghcr.io/fkadusei/pqcscan-collector@sha256:7e7fe1a4c7ddcd85044589000040a1ab60038b231f40fb2313d8fd18ba878839
Collector broker:  ghcr.io/fkadusei/pqcscan-collector-broker@sha256:0e2ae67c6399ebaa184a2e274ef2290a03b6684d4ab563ce1d2113d08c3da049
```

Runs `32810630599`, `32810630543`, and `32810630526` built, attested, signed and verified the exact digests. Separate local Cosign verification passed every role, and Docker Desktop admitted the worker/broker pair plus all three discovery images while denying unavailable digests and unrelated repositories. This is development release and local provenance-admission evidence, not application execution or production qualification.

No persistent Cosign private key or password exists. Every third-party action is pinned to a full commit. The workflow has no pull-request or manual trigger, cannot publish `latest`, and receives only `contents:read`, `packages:write`, and `id-token:write` inside the release job. The checkout does not retain credentials. A release tag from a commit outside `main` fails before checkout or registry authentication. After checkout, the source `pqcscan` version must match the immutable tag exactly.

## First verified worker development release

The first authorized development release completed successfully on 2026-08-15:

```text
Release: v0.25.0
Image:   ghcr.io/fkadusei/pqcscan-worker@sha256:c9d77102ec25ed7aa8a0b40abff82dd6380acd122100032f39b225fa52ddcea2
```

The release workflow verified the exact workflow/tag/source identity. A separate verification run confirmed the Cosign certificate identity and issuer, transparency-log material, Linux AMD64 and ARM64 manifests, and the SPDX plus SLSA provenance attestations attached to each platform. This is development release evidence, not a production deployment or runtime qualification.

## One-time repository governance

Create a GitHub environment named `worker-image-release` and restrict it to `v*.*.*` tags. Protect `main`, restrict matching tag creation to release maintainers, make matching tags immutable, and keep workflow-file changes behind pull requests and required CI. Configure the GHCR package so intended production environments can read it; a private package requires registry authentication.

The current private GitHub Pro development repository enforces that profile: `main` requires an up-to-date GitHub Actions `test` check and pull request, administrators cannot bypass it, the release environment accepts only `v*.*.*` tags, only `fkadusei` can create those tags, and separate no-bypass rules prevent their update or deletion. Tag creation is therefore the explicit development release approval. GitHub Pro does not provide required environment reviewers for a private repository. A production organization must use a plan that supports private-environment reviewers, name at least one independent release reviewer, and prevent self-review; the protected-tag controls remain required.

These repository settings are authoritative external controls and cannot be proven by files in this repository. Review them during release qualification.

## Publishing

After the release commit is merged and the complete release gates pass, create and push an exact version tag:

```bash
git switch main
git pull --ff-only
git tag -a v0.25.0 -m "PQCScan v0.25.0"
git push origin v0.25.0
```

Do not create a release tag until the `worker-image-release` environment and tag protection rules have been reviewed. The workflow summary prints the only deployment form accepted by the Kubernetes baseline:

```text
ghcr.io/fkadusei/pqcscan-worker@sha256:<manifest-list-digest>
```

Version and commit tags are discovery pointers, not deployment authority. Production manifests pin the digest.

## Independent verification

Install a verified Cosign release, authenticate to GHCR when the package is private, and provide the exact values shown by the release run:

```bash
export IMAGE_REF="ghcr.io/fkadusei/pqcscan-worker@sha256:<64-hex-digest>"
export RELEASE_TAG="v0.25.0"
export RELEASE_COMMIT="<40-hex-commit>"
make verify-worker-image
```

The verifier requires the Sigstore certificate identity:

```text
https://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/release-worker-image.yml@refs/tags/<release-tag>
```

and issuer `https://token.actions.githubusercontent.com`. It also verifies signed source, commit, and release-ref annotations. Cosign validates that the signature payload contains the requested image digest and checks transparency-log material; the script does not expose insecure bypass flags.

BuildKit stores the SBOM and provenance as OCI attestations referenced by the signed manifest list. Signing the manifest-list digest therefore protects the descriptors that select those attestations. Review the attached SBOM, materials, platforms, and builder information before promotion.

## Current boundary

Discovery images use `make verify-discovery-image` with `IMAGE_REF`, `RELEASE_TAG`, and `RELEASE_COMMIT`. The verifier accepts only the fixed controller, collector, or collector-broker repository at a lowercase SHA-256 digest, derives the expected role, and binds it to `release-discovery-images.yml` at the exact tag. No discovery digest is documented as published until the tag workflow and independent verification complete.

Worker credential-broker images use `make verify-worker-broker-image` with the same three inputs. Its verifier accepts only `ghcr.io/fkadusei/pqcscan-credential-broker@sha256:<digest>`, the exact `release-worker-broker-image.yml` tag identity, and the signed `credential-broker` role. It cannot verify a worker or collector-broker image.

This slice supplies the fail-closed GHCR build/sign/verify pipeline, the independently verified `v0.25.0` development image, and a human/CI verification command. The separate Kubernetes overlay now enforces the Cosign v3 signing bundle and has passed local private-registry admission; it does not yet package a production policy-controller or Helm/OpenShift release, mirror artifacts for an air gap, retain an offline Sigstore trust root, or qualify a production release. GitHub artifact attestations are not a required control because GitHub documents private-repository support as an Enterprise Cloud feature; the OCI-native BuildKit and Cosign path remains portable.
