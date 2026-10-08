# ADR 0264: Define a dormant report-1.7 job and lease capability

Date: 2026-10-08
Status: accepted for PQC-052B2G6C3 C4 contract groundwork; issuance disabled

## Context

ADR 0263 defines a receiver-first report-1.7 `source_context`, but all
current jobs, leases, workers and hosted result envelopes reject it. The
independent review confirmed C1–C3 and requires a numbered job schema and
exact lease capability (C4) before any signed producer or hosted admission.
Adding report 1.7 to an allowlist, or treating a runner's request as authority,
would bypass that ordering.

## Decision

Define scan-job schema **1.3.0** with a required closed
`source_context_capability` object containing only fixed report **1.7.0**,
context **1.0.0** and policy-result **1.1.0** versions. It requires an immutable
repository target and the existing asset, owner, ruleset, policy and evidence
references. Jobs 1.0–1.2 forbid the new object. Report 1.7 remains disjoint
from npm report 1.6; no combined evidence contract is inferred.

Add an optional typed source-context capability to the internal lease and
wire lease view. The exact job/lease validator requires matching capability,
job/tenant identity, active bounded UTC lease, ordered hybrid signer pair and
expiry no later than the job deadline. A matching lease value is **not** an
execution authorization. Current leases carry no such value.

The deliberately closed issuance gates remain:

- The administrator job route still constructs only governed 1.1 or 1.2
  jobs. Direct PostgreSQL `CreateJob` rejects 1.3 before any database access.
- The runner lease API rejects any presence of the new request field,
  including empty or `null`, before reaching its store. Its SQL selector
  remains restricted to 1.0–1.2; no 1.3 queue or lease row is created.
- Existing workers do not request the capability. A forged 1.3 grant,
  even with a matching typed lease, is rejected before acquisition/scanning;
  a legacy job carrying a substituted capability is also rejected.
- `execution.ValidateResult` and every current hosted result path continue
  to reject report 1.7. Legacy and hybrid acceptance also reject a lease
  with the new capability even when its report uses an older schema. No
  report emitter, signature profile, policy
  evaluator, persistence, dashboard or posture behavior changes.

This is a **built, non-issuing contract**, not completion of hosted C4
activation and not production qualification. No migration is required for
the dormant representation because the database stores no 1.3 jobs or lease
capabilities. Future durable issuance must add an explicitly reviewed
database migration and profile/runner/operator gate; absent or mismatched
lease capability must fail closed. The new job schema is not a way for a
target, tenant, or worker to select an algorithm or compliance decision.
Before any 1.3 issuer or lease store is enabled, its JSON ingress must also
gain a reviewed duplicate-key and resource-budget parser; the current
non-issuing parser is not a substitute for that activation gate.

## Rollout and testing consequences

Test valid 1.3 round-trip and exact job/lease matching; reject absent,
mis-versioned, legacy, TLS, cross-job/tenant, inactive, expired or wrong
signature capability. Test that a valid dormant job cannot reach store
persistence or worker acquisition, and that runner lease requests are denied
before the store. Existing 1.0–1.2 jobs and reports remain compatible.

Before activation, C4 still needs a separately versioned *durable* lease
snapshot and operator-selected job creation under exact policy-profile
compatibility. C5–C12 additionally require independent build/purpose and
suppression-authority review, complete hybrid signature/evidence-digest
binding, downgrade/replay/tenant/asset/commit/disclosure/rollback tests,
native/non-cgo parity, resource/fuzz upkeep and a separate production-action
policy. Current report-1.7 ingress rejection must remain until those gates
pass. This ADR creates no rollout switch or fallback.
