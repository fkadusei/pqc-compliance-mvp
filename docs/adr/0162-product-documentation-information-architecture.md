# ADR 0162: Product documentation information architecture

## Status

Accepted and implemented for `PQC-051A` without changing source version 0.92.0. This is a documentation-governance decision and adds no runtime, schema, persistence, identity, cryptographic, deployment, or production-qualification capability.

## Context

PQCScan has extensive architecture, security, operations, qualification, API, and provider documentation. As the product expanded, task-oriented instructions became distributed across engineering authorities and component runbooks. Administrators and developers needed a professional entry point that explained what to read, where values come from, which procedures are executable, and which capabilities remain planned or unqualified.

A single monolithic manual would duplicate fast-changing contracts and create a second source of truth. A cloud-hosted documentation service would also weaken the local, on-premises, and air-gapped product model.

## Decision

PQCScan adopts a layered, repository-native documentation system:

1. `DOCUMENTATION_HOME.md` is the canonical role- and task-based entry point.
2. Audience guides under `docs/admin/`, `docs/operator/`, `docs/developer/`, and `docs/reference/` explain outcomes and link to detail.
3. Existing component documents and qualification runbooks remain procedure and evidence authorities.
4. The charter, HLD, LLD, threat model, schemas, ADRs, status, traceability, TODOs, roadmap, changelog, and validation record remain engineering authorities.

Audience guides summarize but do not redefine contracts. They carry audience, applicable source, status, and review date; distinguish built/local/evaluation/production/planned states; state failure and security boundaries; use relative internal links; and prefer primary external standards/provider references.

Documentation is part of feature completion. A behavior-changing slice updates affected administrator, operator, developer, configuration, API/schema, security, qualification, and recovery guidance in the same pull request. Documentation never contains real secret values, credentials, recovery capabilities, private-key bodies, or customer evidence.

The documentation remains usable directly from the repository and in air-gapped environments. A future static documentation artifact may add navigation/search, accessibility and automated link checking, but it cannot require remote runtime content or replace the repository authorities.

## Consequences

Readers receive one clear entry point and role-specific guidance without losing the precision of existing engineering documents. Maintainers gain an explicit upkeep contract. Duplicate prose is kept bounded through links, and capability status remains honest.

`PQC-051B` will expand exact provider/deployment instructions only as adapters become executable. `PQC-051C` may add a versioned accessible static documentation build, automated link/release checks and signed air-gap-capable delivery. Neither follow-up can convert a scaffold or local test into production qualification.
