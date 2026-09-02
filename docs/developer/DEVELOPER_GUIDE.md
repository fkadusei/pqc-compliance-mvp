# PQCScan developer guide

- **Audience:** contributors, integrators, plugin/provider authors, security reviewers, and release engineers
- **Applies to:** source `0.93.1`
- **Status:** Built development guide
- **Last reviewed:** 2026-09-01

## Before changing the product

Read [Project charter](../PROJECT_CHARTER.md), [Status](../STATUS.md), and the repository `AGENTS.md`. Then read the relevant [HLD](../HLD.md), [LLD](../LLD.md), [Threat model](../THREAT_MODEL.md), [Traceability](../TRACEABILITY.md), schema, operations guide, and ADRs.

The core invariants are:

- only deterministic, versioned policy decides cryptographic posture;
- incomplete or untrusted evidence cannot become GREEN;
- private-key bodies and secrets never enter the platform;
- discovery is read-only and remediation is a separate future trust boundary;
- tenant, actor, policy, owner, provider, credential, and network authority come from authenticated governance state;
- strict schemas, bounded inputs, provenance, replay/idempotency, forced RLS, and closed errors are preserved;
- local/cloud-free behavior remains first class;
- all product cryptography is versioned and replaceable through the crypto-agility registry.

## Repository map

| Area | Purpose |
|---|---|
| `cmd/` | CLI and deployable process entry points |
| `internal/` | Scanner, policy, API, identity, persistence, workers, providers, and governance packages |
| `schemas/` and `docs/schema/` | Versioned machine and human schema contracts |
| `cryptodb/` | Deterministic cryptographic detection/rule data |
| `config/` and `configs/` | Strict non-secret examples and schemas |
| `deploy/` | Review-first infrastructure and packaging foundations |
| `web/` | React/TypeScript dashboard workspace and tooling |
| `testdata/` | Synthetic fixtures; never real secrets or customer data |
| `docs/adr/` | Architecture Decision Records |
| `docs/qualification/` | Exact live-provider/platform qualification runbooks |

The detailed package and interface map is in [Low-Level Design](../LLD.md).

## Build and test

The minimum Go version and optional Tree-sitter dependencies are maintained in the [README](../../README.md). Common gates are available through `make`.

For every change, run the proportional tests plus:

```bash
make test-governance
make test-local
make test-platform-builds
go vet ./...
go mod tidy -diff
git diff --check
```

Persistence, discovery, identity, browser, Kubernetes, signing, and live-provider changes have additional focused gates documented in the repository release-validation skill and [Validation record](../VALIDATION.md). A skipped or environment-blocked test is not a pass.

## Adding or changing a scanner detector

1. Define the bounded evidence and operation semantics.
2. Keep target code inert: never execute, import, resolve, or make implicit network calls.
3. Strip comments where required and avoid findings from documentation/examples unless explicitly governed.
4. Emit normalized findings through existing interfaces.
5. Keep private-key detection marker-only; never parse or fingerprint private material.
6. Add positive, negative, comment, malformed, oversized, path-containment, and secret-canary fixtures.
7. Update the [README scan guidance](../../README.md#setup-and-use), [CryptoDB rules](../../internal/cryptodb/rules.json), [report schema](../schema/report.schema.json), and coverage behavior.

## Adding a policy or standard

Policy must remain deterministic, versioned, immutable, explainable, and separate from AI. Define precedence, effective dates, thresholds, unknown behavior, exceptions, and migration compatibility. Ambiguous evidence becomes review/GRAY, never GREEN. See the [policy-profile schema](../schema/policy-profile.schema.json), [ADR 0035](../adr/0035-immutable-organization-policy-profiles.md), and [ADR 0034](../adr/0034-operation-aware-classical-policy.md).

Organization or regional policy composition is planned; do not encode one customer’s mutable policy directly into scanner logic.

## Adding a provider adapter

Implement behind the existing provider-neutral contract. Pin the exact provider class, authority, endpoint, algorithm, purpose, identity, tenant, and response. Do not add fallback from a secure provider to file or memory custody. Keep credentials outside configuration and reports. Add substitution, wrong-tenant/role, expiry/revocation, replay, malformed/oversized response, provider outage, cancellation, and secret-canary tests.

For cryptographic providers, register the product use in `internal/cryptoagility` with algorithm-labelled profile, authority source, replacement boundary, migration plan, and downgrade closure. See [Key management and KMS](../admin/KEY_MANAGEMENT_AND_KMS.md).

## Changing persistence or APIs

- Add an append-only checksummed migration; never edit an applied migration.
- Preserve organization-bearing keys, forced RLS, restricted grants, immutability, and actor audit.
- Version transmitted/stored schemas and define compatibility intentionally.
- Reject unknown fields, mixed authority, changed idempotency content, and ambiguous legacy behavior.
- Update OpenAPI, generated/static contracts, negative tests, operations documentation, and migration/rollback guidance.
- Browsers, workers, and collectors access PostgreSQL only through authenticated application boundaries.

## Frontend development

The browser is a presentation client over bounded authenticated BFF routes. It never computes posture, connects to PostgreSQL, runs scanners, selects tenant/policy/provider authority, accepts secret bodies, or caches evidence offline. The selected stack and boundaries are documented in [Frontend architecture](../PQCSCAN_FRONTEND_ARCHITECTURE.html). Use the protected local environment in [Local web dashboard](../LOCAL_WEB_DASHBOARD.md) for manual evaluation.

## Documentation and completion

Follow [Documentation standards](../DOCUMENTATION_STANDARDS.md). A slice is complete only when code, schemas, migrations, tests, threat boundaries, audience instructions, status, traceability, TODOs, changelog, validation, and architecture agree. Use charter status vocabulary and record limitations separately from completed implementation.

## External references

- [Go documentation](https://go.dev/doc/)
- [PostgreSQL documentation](https://www.postgresql.org/docs/current/)
- [OpenAPI Specification](https://spec.openapis.org/oas/latest.html)
- [CycloneDX](https://cyclonedx.org/)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

External standards inform implementation; PQCScan’s versioned contracts and ADRs remain the product authority.
