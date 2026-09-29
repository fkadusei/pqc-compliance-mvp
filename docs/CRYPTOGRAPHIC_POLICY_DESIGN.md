# Organization cryptographic policy design

**Normal local scan subset:** ADR 0219 adds explicitly digest-pinned repository-scan evaluation and actual ruleset/report identity; ADRs 0220/0221 advance the sidecar to schema 1.2 with main HTML display and an exact policy snapshot. This remains local operator selection, not governed organization activation; sidecars are not integrated into hosted history/worker acceptance.

**Hosted execution subset:** ADRs 0222/0223 let a capable authenticated runner retrieve only the policy selected by a new governed job, evaluate it over the final report, and submit a hybrid-signed decision. The receiver independently recomputes it before acceptance. ADR 0224 projects only minimized accepted metadata to authorized dashboard readers. ADR 0225 adds a separate local, unsigned positive-evidence preview without changing built-in readiness.

**Executable local subset:** ADR 0218 supplies six-kind saved-report policy preview through pqcscan policy-evaluate, with exact content identity and PASS/FAIL/UNKNOWN/NOT_APPLICABLE outcomes. This is not hosted policy activation, full requirement-vocabulary execution, or affirmative quantum readiness. See POLICY_REQUIREMENT_EVALUATION.md.

**Correctness correction:** ADR 0217 / PQC-026A0 supersedes permissive quantum aggregation. Current v2 issues quantum RED for known vulnerability and GRAY otherwise because positive readiness obligations are not yet implemented. Combined assessments lead offline reports; hosted organization-requirement decisions are separate and cannot promote PQC status. A future restricted OPA adapter remains unbuilt.

Reviewed: 2026-09-28. Governing decisions: [ADR 0206](adr/0206-scanner-first-evidence-and-policy-boundaries.md), [ADRs 0222–0224](adr/0224-minimized-policy-dashboard-projection.md) and [ADR 0225](adr/0225-scoped-positive-quantum-evidence-preview.md). Status: accepted design constraints, executable local subset, locally qualified hosted exact-profile evaluation and local scoped evidence review; not affirmative whole-asset approval, a complete policy lifecycle or production qualification.

## Current implementation

`internal/policy` performs built-in deterministic PQC aggregation. `internal/classical` provides a policy interface and a default versioned `NISTBaseline`; typed parameter extraction currently occurs inside classical evaluation. `internal/policyprofile` provides strict non-executable JSON profile validation. The organization-admin API registers and reads immutable tenant-scoped profiles. Dispatch checks selected profile dates, compatibility and content identity and binds a policy reference into the scan job.

Registration, effective dates, job identity and lease-bound retrieval alone do not prove execution. For new schema-1.1 jobs, the worker evaluates six supported requirement kinds and signs the decision; the server re-evaluates before acceptance. Minimized accepted metadata reaches authorized dashboard reads. Governed activation/assignment, cryptographic-policy authoring UI, composition, exceptions, signed positive-evidence review and distribution are unfinished. Authentication provider-change policies already exposed in administration govern a different domain and must not be advertised as cryptographic policy management. No OPA/Rego runtime is currently used for this feature.

## Accepted requirements

1. Preserve observations independently of decisions. Normalize supported algorithms, operations and typed parameters before policy evaluation; version any extraction change and retain provenance. A policy cannot invent evidence, suppress unknowns or silently improve coverage.
2. Bind every evaluation to immutable evidence identity, policy content/version, evaluator version, applicable assignment/context versions and explicit evaluation time. The exact selected policy must actually execute. Reject unsupported requirements or evaluator/profile mismatches explicitly; copying the job policy reference into the result is insufficient proof.
3. Keep PQC readiness, classical security, named standards, organizational compliance and coverage distinct. An organization may define its own posture but cannot relabel a named standard's result. Exceptions record accepted risk; they do not change cryptographic strength or erase the underlying finding.
4. Define rule applicability by supported operation, asset/environment context, parameters, dates and authority. Signing versus historical verification and encryption versus legacy decryption may have different rules. Missing applicability evidence is not proof of non-applicability.
5. Specify pass, violation, insufficient-evidence, not-applicable and evaluation-error semantics before introducing schema values. Known violations remain visible under incomplete coverage; missing evidence, evaluator errors and unresolved conflicts cannot yield GREEN. These terms describe required behavior, not existing public enums.
6. Treat customer policies as structured data authored in a private admin UI or submitted through the same secured domain API. Strict parsing, size/rule/resource limits and a closed requirement vocabulary apply. A PDF or prose document is source material for reviewed authoring, not automatically enforceable policy. AI-generated suggestions require review and cannot activate policy.
7. Use immutable revisions and a governed lifecycle: draft, validation, evidence-based impact preview, authorization, activation/assignment, retirement and deliberate rollback. Concrete state enums and migrations remain implementation work. Revalidate expected versions, current actor authority and idempotency; persist changes and safe audit atomically. One authorized administrator is the default unless organization policy requires additional assurance or independent approval.
8. Define explicit composition for platform, named-standard, regional, industry, organization, business-unit and asset requirements. Do not use universal 'strictest wins' or file order. Specify supported combination rules, non-overridable safety invariants and conflict outcomes. Ambiguity blocks activation or produces an explicit evaluation error.
9. Assign policies using authenticated governed asset/context state. Exceptions bind exact scope/rules/version, rationale, owner, approver, compensating controls and expiry. Test expiry, revocation, changed scope and concurrent decisions. Preserve the original result alongside exception disposition.
10. Re-evaluate retained evidence when sufficient. Create a new assessment at an explicit time; preserve the original. New evidence requirements, stale observations or incomplete retention require recollection rather than guessing. Distinguish historical replay from assessment against current policy/time.
11. Distribute authorized, integrity-verified, version-compatible bundles with activation receipts, revocation and rollback protection. Offline operation needs an explicit permitted validity period and expired-policy behavior. Never silently replace a missing selected policy with the default baseline. Signatures authenticate origin/integrity, not correctness of policy rules.
12. Explain decisions with safe observed values, source/evidence references, rule ID, requirement, applicability, policy version, evaluation time and reason. Minimize logs: no raw source, credentials, private keys, tokens or unrestricted provider content. Test tenant isolation and bounded decision output.

## Implementation sequence and acceptance

| Work item | Required implementation and evidence |
|---|---|
| PQC-026A — Exact profile evaluation | Separate evidence normalization from evaluation where needed; implement the existing closed requirement vocabulary incrementally; reject unsupported kinds; resolve and execute the exact content/version; bind the decision to evidence/evaluator/time. Cover profile substitution and missing/expired/incompatible policy. |
| PQC-030 — Preview and re-evaluation | Evaluate a candidate version against a fixed authorized evidence snapshot; explain changed decisions and missing facts; preserve historical assessments. Preview does not activate or grant execution authority. |
| PQC-026B — Lifecycle UI/API | Shared private domain operations for authoring/upload, validation, authorized atomic activation, retirement and deliberate rollback; immutable versions, expected-version/idempotency and audit; stale preview cannot authorize changed content. |
| PQC-027 — Composition | Document and test operation-specific precedence/combination and conflict handling. Named standards retain their own results. |
| PQC-028 — Assignments/exceptions | Scoped governed assignment and expiring accepted-risk records with no silent suppression or standards relabeling. |
| PQC-029 — Distribution | Verified bundles, pinned versions, rollout receipts, bounded offline validity, revocation, rollback/downgrade denial and disconnected tests. |
| PQC-031 — Reviewed packs | Maintain source edition/status, applicability, effective dates, reviewer and fixtures. Separate draft guidance from adopted final requirements. |

Scanner PQC-052A/B remains immediate priority. Exact profile evaluation is the recommended next policy milestone; it does not require replacing Go with OPA. Any future Rego adapter requires its own reviewed execution/resource/capability constraints, identical decision contracts and conformance tests. Engine choice does not supply policy governance automatically.

Demonstrate one fixed RSA-2048 signing observation against two illustrative organization policies (minimum 2048 and minimum 3072): organizational decisions differ with exact rule reasons while PQC interpretation remains independent. Unknown size must remain unresolved for both. Add boundary values, operation mismatch, conflicting rules, unsupported requirements, explicit clock/expiry, duplicate IDs, tenant substitution, concurrency, resource limits and deterministic-repeatability tests. Tightening a minimum threshold cannot make a previously failing identical applicable observation pass. These examples are product tests, not universal standards requirements.

## Open choices

- Which requirement subset ships in PQC-026A and the precise new decision schema.
- Exact composition semantics per requirement and handling of organization relaxations without changing named-standard results.
- Signing/distribution envelope and offline validity defaults.
- Approval thresholds for sensitive policy changes; no universal m-of-n requirement has been selected.
- Whether customer demand justifies a future restricted OPA/Rego adapter.

## References

- [NIST SP 800-57 Part 2](https://csrc.nist.gov/pubs/sp/800/57/pt2/r1/final): organizational key-management policy and practices.
- [OPA policy testing](https://www.openpolicyagent.org/docs/policy-testing), [bundles](https://www.openpolicyagent.org/docs/management-bundles), and [decision logs](https://www.openpolicyagent.org/docs/management-decision-logs): implementation patterns, not an adopted runtime dependency.
