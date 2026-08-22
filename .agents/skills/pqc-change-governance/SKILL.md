---
name: pqc-change-governance
description: Keep PQCScan implementation, architecture, security boundaries, ADRs, status, TODOs, and validation evidence synchronized. Use for any PQCScan feature, fix, refactor, schema or migration change, policy/rule change, collector, API, worker, credential, identity, cryptography, infrastructure, deployment, architecture, or documentation slice that could alter behavior or project status.
---

# Govern a PQCScan change

## Establish authority

1. Read `AGENTS.md`, `docs/PROJECT_CHARTER.md`, and `docs/STATUS.md` completely.
2. Read only the relevant HLD, LLD, threat-model, traceability, schema, operations, and ADR material.
3. Inspect the current code and tests before proposing a new abstraction.
4. State the user outcome, current architecture gap, affected trust boundaries, data classes, tenant authority, failure behavior, and deployment profiles.

Treat repository documents as the source of truth. Do not copy evolving architecture facts into this skill.

## Classify the change

Require an ADR when the change alters a trust boundary, authority source, persistence model, cryptographic profile, schema compatibility, deployment assumption, external dependency, or irreversible operational decision.

Require a schema version or migration plan when stored or transmitted contracts change. Preserve backward compatibility intentionally; reject accidental downgrade or ambiguous legacy behavior.

## Preserve invariants

- Keep posture deterministic and separate from AI.
- Fail incomplete or uncertain evidence to GRAY/review, never GREEN.
- Keep private-key bodies, secrets, credentials, raw provider content, and local paths outside evidence, storage, reports, logs, and audit.
- Derive tenant, actor, policy, rules, owner, execution, credential, and network authority from authenticated governance state.
- Keep collectors read-only, bounded, cancellable, provenance-aware, and modular.
- Preserve strict parsing, root containment, SSRF/egress controls, RLS, replay/idempotency, chronology, and closed errors.
- Register every new product cryptographic use in `internal/cryptoagility` with a versioned profile, source mapping, replacement boundary, migration plan, downgrade closure, and no tenant-selected fallback.
- Preserve the local/cloud-free path and provider-neutral interfaces.

Stop and surface the conflict when a requested change would violate the charter or broaden authority beyond the request.

## Implement in a bounded slice

1. Prefer the smallest executable vertical slice with explicit extension points.
2. Add positive, negative, adversarial, tenant-isolation, replay, concurrency, and resource-bound tests in proportion to risk.
3. Do not silently convert a descriptive asset relationship, provider observation, or imported status into scan authority or posture.
4. Keep production adapters behind verified contracts; do not add fallback from a configured secure provider to a development adapter.

## Synchronize durable records

Update only the records affected by the change:

- HLD/LLD and threat model for architecture or trust changes.
- ADR for a material decision.
- `docs/STATUS.md` for capability status or immediate-next changes.
- `docs/TRACEABILITY.md` for design/code/test/status mapping changes.
- `TODOS.md` and `ROADMAP.md` for build order or remaining work.
- `CHANGELOG.md` and `docs/VALIDATION.md` for implementation and verified evidence.
- A new versioned architecture HTML file when the visual system state changes; preserve earlier diagrams as historical snapshots.
- Every new `CURRENT_ARCHITECTURE_VXX.html` snapshot must include a visible legend explaining green, yellow, and gray box borders and must state that architecture colors are not cryptographic posture.

Use the charter vocabulary: built, locally qualified, evaluation only, production qualified, or planned.

## Close the slice

1. Invoke `$pqc-release-validation` and run proportional gates.
2. Run `make test-governance`.
3. Inspect `git diff --check`, the complete diff, and working-tree status.
4. Report what changed, what was verified, what remains unqualified, and the next bounded slice.
