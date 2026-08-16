# ADR 0058: Versioned project governance and drift control

## Status

Accepted.

## Context

PQCScan now spans a local scanner, deterministic policy, hosted control plane, workers, credential and identity boundaries, external evidence, portable deployment, managed signing adapters, and continuous discovery. Design and validation facts were spread across HLD/LLD, product principles, TODOs, roadmap, ADRs, validation notes, architecture diagrams, and conversation history. The written HLD remained current, but the interactive diagrams and one compound worker TODO no longer accurately represented the implemented boundary.

Conversation history and reusable agent instructions are not reliable architecture databases. Duplicating changing design facts inside skills would create another source of drift, while documentation-only rules would not be automatically checked.

## Decision

Use a layered, versioned governance model:

1. `PROJECT_CHARTER.md` and `PRODUCT_PRINCIPLES.md` define non-negotiable invariants and status vocabulary.
2. HLD, LLD, schemas, threat model, and accepted ADRs define architecture and contracts.
3. `STATUS.md` provides the canonical current capability boundary and immediate next slice.
4. `TRACEABILITY.md` maps capabilities and invariants to design, implementation, validation, and remaining qualification.
5. `TODOS.md` and `ROADMAP.md` order future work without overriding the charter.
6. `AGENTS.md` makes the governance entry points and security boundaries mandatory for repository work.
7. Repository-local `pqc-change-governance` and `pqc-release-validation` skills define repeatable procedures but link to authoritative documents instead of duplicating evolving architecture facts.
8. A portable Go governance test and explicit CI/Make target verify required artifacts, skill completeness, source-version/status alignment, canonical diagram links, current-edge language, tab structure, and decomposed TODO qualification tracks.
9. Maintain `CURRENT_ARCHITECTURE_V3.html` as the compact synchronized visual and `PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html` as its synchronized four-tab companion. Create a new versioned current-architecture artifact when the visual state changes; keep older diagrams as historical snapshots.

## Consequences

- Future agents and contributors have one ordered entry point and an explicit definition of done.
- Skills remain concise procedural aids rather than competing design authorities.
- Objective drift such as stale version labels, missing governance artifacts, broken tab contracts, scaffold skill text, incorrect canonical diagram links, or collapsed qualification TODOs fails CI.
- Semantic architecture review still requires human and agent judgment; automated checks cannot prove that prose or a diagram is conceptually correct.
- Every architectural-status change carries a small documentation and validation cost in the same pull request.
