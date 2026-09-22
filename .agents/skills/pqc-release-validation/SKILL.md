---
name: pqc-release-validation
description: Select, run, and report proportional PQCScan validation gates before a change is declared complete, committed, pushed, released, or production-qualified. Use for PQCScan test requests, pre-commit checks, pull-request preparation, CI investigation, release readiness, provider qualification, architecture/status synchronization, or claims that a security-sensitive slice is done.
---

# Validate a PQCScan change

## Start with claim and scope

1. Inspect the diff and identify changed packages, schemas, migrations, trust boundaries, platforms, deployment assets, and documentation claims.
2. Decide whether the claim is built, locally qualified, evaluation only, or production qualified using `docs/PROJECT_CHARTER.md`.
3. Never infer production qualification from unit tests, mocks, dry runs, cross-compilation, rendered manifests, or a cloud-free provider harness.

## Always run

```bash
make test-governance
git diff --check
```

Read `docs/TESTING_STRATEGY.md` and record the change classification, affected consumers, selected gates and why omitted gates do not apply. Documentation-only work does not require runtime or browser suites. Scanner-only work requires scanner accuracy, safety, CLI/engine/report integration and applicable native/fallback/platform tests, not unrelated dashboard tests. Shared schemas, dependencies, build/release changes or uncertain impact require broader validation. Never bypass required remote checks.

## Full regression baseline

For cross-component changes, releases and scheduled regression, run the baseline below plus applicable focused, frontend/browser and integration gates. Scanner-only Go changes still require affected-package tests/builds and vet; module changes require tidy validation and broader dependency-impact review.

```bash
make test-local
make test-platform-builds
go vet ./...
go mod tidy -diff
```

Build affected commands and inspect the final diff. If the sandbox blocks loopback tests or an external provider, report that limitation and run the nearest cloud-free gate; do not relabel the result as passed.

## Select focused gates

- Discovery or observation changes: `make test-discovery` and `make postgres-test` when persistence changes.
- PostgreSQL, API, RLS, jobs, leases, imports, or migrations: `make postgres-migrate` then `make postgres-test` against the disposable development database.
- Workload identity or mTLS: `make test-workload-identity` and `make test-certificate-lifecycle`.
- Signing custody: `make test-signing-custody`.
- Worker sandbox or deployment policy: `make test-deployment-policy`.
- Helm or Kubernetes/OpenShift packaging: `make install-helm` then `make test-helm-package`.
- Worker release workflow or image policy: `make test-release-policy`; use `make verify-worker-image` only with an authorized immutable image reference.
- AWS KMS: keep `make test-signing-custody` as the ordinary gate; run `make test-aws-kms-live` only with explicit authorization and temporary workload credentials.
- AWS KMS imported GitHub App signing: keep `make test-signing-custody` and the CloudFormation lint/Guard checks as ordinary gates; run `make test-aws-kms-app-live` only after explicit authorization, approved external import custody, exact fingerprint, and temporary workload credentials.
- Google Cloud KMS: keep `make test-signing-custody` as the ordinary gate; run `make test-google-cloud-kms-live` only with explicit authorization and approved resources.
- Parser/evidence-safety changes: run affected fuzz targets for a bounded period plus private-key canary and allocation tests.

## Require adversarial evidence

For trust-boundary changes, verify wrong tenant/actor/runner, replay, changed idempotency content, revoked or expired identity, downgrade/algorithm substitution, malformed and oversized input, concurrency, cancellation, secret-canary stripping, and generic error behavior as applicable.

For a production qualification claim, require real approved provider/platform evidence, least-privilege denial tests, audit correlation, rotation/revocation, throttling/quota behavior, recovery/upgrade behavior, retained immutable references, and independent approval.

Use `docs/PRODUCTION_QUALIFICATION_PLAN.md` as the execution sequence, copy `docs/PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md` into the approved restricted evidence system, and execute every applicable `docs/qualification/` runbook. A runbook, scaffold, planned command, blocked test, or incomplete evidence package cannot support a production-qualified claim.

## Report accurately

Record commands and outcomes in `docs/VALIDATION.md` when the repository's verified boundary changes. Separate:

- passed gates;
- skipped opt-in gates;
- environment-blocked gates;
- known limitations;
- required live qualifications.

Do not report a skipped, cached-only, unrun, or environment-blocked gate as successful.
