# ADR 0002: Deterministic policy engine separate from AI

- Status: Accepted
- Date: 2026-08-08

Compliance/readiness results must be repeatable, explainable, testable, and attributable to a rule/policy version. Scanners emit facts and a pure engine evaluates them. AI may later summarize or suggest remediation, but cannot create, suppress, or change authoritative findings without an explicit governed workflow.
