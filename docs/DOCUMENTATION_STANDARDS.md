# Documentation standards

- **Audience:** maintainers, reviewers, technical writers, and release owners
- **Applies to:** all PQCScan documentation
- **Status:** Built documentation governance
- **Last reviewed:** 2026-09-04

## Purpose

PQCScan documentation is part of the product contract. This standard keeps user instructions, architecture, security boundaries, implementation status, and validation evidence synchronized without turning one guide into an unmaintainable source of truth.

## Information architecture

The documentation has four layers:

1. [Documentation home](DOCUMENTATION_HOME.md) routes readers by task and audience.
2. Audience guides under `docs/admin/`, `docs/operator/`, `docs/developer/`, and `docs/reference/` explain workflows in clear language.
3. Component and qualification documents provide detailed procedures and evidence requirements.
4. The charter, HLD, LLD, threat model, ADRs, schemas, traceability, status, TODOs, roadmap, changelog, and validation record remain the engineering authorities.

Audience guides summarize and link; they do not silently redefine contracts. When a guide and an authority conflict, stop, preserve the safer behavior, and correct both in one pull request.

## Required guide header

Every maintained audience guide must state:

- intended audience;
- applicable source or schema version;
- accurate status using charter vocabulary;
- last review date.

Operational sections should identify prerequisites, procedure, validation, failure or rollback behavior, security considerations, limitations, and authoritative links. Planned procedures must be labeled planned and must not be written as if executable.

## Writing rules

- Lead with the outcome and use plain language before implementation detail.
- Use exact product names, protocol versions, configuration profile names, and route names.
- Separate what is built from what is locally or production qualified.
- State who owns an action and what authority it requires.
- Explain fail-closed behavior and safe recovery.
- Prefer stable relative repository links and authoritative primary external sources.
- Do not copy large command sequences when a maintained runbook already owns them.
- Do not say “production ready,” “compliant,” or equivalent for contracts, mocks, local tests, or scaffolds.
- Do not use posture colors to describe implementation status.

## Secret and evidence safety

Documentation must never contain real passwords, access tokens, OAuth client secrets, private-key bodies, recovery capabilities, secret values, or customer evidence. Examples use descriptive placeholders and explain their approved source. Do not encourage command-line arguments for secrets when protected files, workload identity, runtime secret resolution, or standard input is available.

Private keys never enter PQCScan. Documentation may describe external custody, public keys, public fingerprints, key identifiers, algorithms, and bounded non-secret metadata. Screenshots and terminal output must be reviewed for credentials, personal data, local paths, repository names, and provider identifiers before publication.

## Link policy

- Link to repository documents relatively so forks and air-gapped copies work.
- Link externally only to authoritative standards or provider documentation when practical.
- Record the product behavior in PQCScan documents; do not make an external page the sole definition of a PQCScan security decision.
- Check changed relative links before merge.
- If a vendor moves a page, update the link without changing PQCScan behavior unless a separate reviewed change is required.

## Change requirements

A behavior-changing slice updates the affected audience guide in the same pull request. The definition of done includes, where relevant:

- administrator setup and configuration;
- operator health, recovery, backup, upgrade, and rollback;
- developer contracts and extension points;
- API or schema reference;
- security boundary and known limitations;
- qualification procedure and retained evidence expectations;
- status, traceability, TODO, roadmap, changelog, and validation synchronization.

For every executable development slice, explicitly review all three maintained audience views:

- **User and administrator guidance:** explain what a person can do, required authority, safe inputs, visible failure behavior, current limitations, and whether a manual UI workflow exists.
- **Developer guidance:** identify the owning package or interface, extension contract, forbidden data and authority, compatibility rules, and proportional tests.
- **Operator guidance:** describe persistence or dependency impact, health and audit expectations, safe outage/recovery behavior, deployment implications, and any new qualification work.

If a slice does not change one audience's procedure, record that the guide was reviewed and why no procedural change is needed. Source-version metadata alone is not a substitute for audience guidance when behavior changes.

A material change to authority, persistence, cryptographic format, trust boundary, deployment assumption, or compatibility still requires an ADR. Pure clarification normally does not.

## Review and validation

Reviewers must verify:

1. instructions match the executable contract;
2. status claims match [Status](STATUS.md);
3. examples contain no secrets or private material;
4. internal links resolve;
5. external links point to primary authorities;
6. failure and recovery behavior is described;
7. production qualification is not inferred from local validation.

Run `make test-governance` plus the proportional gates selected by the repository release-validation skill. Documentation-only changes still require local, platform-build, vet, module-tidy, and diff checks before completion because governance tests compile with the product.

## Ownership and review cadence

The maintainer changing a capability owns the corresponding documentation update. Release owners review the home page, status, current architecture pointer, configuration reference, and operator guidance at each release boundary. Provider-specific links and qualification prerequisites should be reviewed before every live qualification, even when application code is unchanged.
