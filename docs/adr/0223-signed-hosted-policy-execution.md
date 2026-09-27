# ADR 0223: Signed, re-evaluated hosted policy decisions

Date: 2026-09-26
Status: accepted; built and locally qualified with evaluation identity

## Context

ADR 0222 lets a runner read its exact lease-selected policy, but the old signed result only repeats a policy reference. It neither proves that requirements were run nor prevents a validly signed, self-serving result from being accepted. Existing schema-1.0 jobs and accepted results must remain interpretable without silently treating them as policy-evaluated.

## Decision

- Newly created administrator and discovery-dispatched jobs use job schema 1.1.0. Historical schema-1.0 jobs retain their original meaning and can drain with result schema 1.0.0. A job/result version mismatch is rejected. The existing database schema-version and JSONB columns need no destructive migration.
- Job creation/dispatch also reject registered profiles whose requirements are not in the executable six-kind vocabulary, whose rule count exceeds its bound, or whose selected report/job/ruleset compatibility is absent; registration by itself remains descriptive and does not activate unsupported rules.
- New workers declare policy-result capability 1.3.0 when leasing. A legacy runner can lease only historical jobs. The server requires result schema 1.1.0 for every new job regardless of broad receiver allowlists; a signed legacy envelope or Ed25519-only submission cannot downgrade it.
- Before acquisition the worker verifies its fixed embedded CryptoDB version and SHA-256 job pin, retrieves the authenticated lease-bound profile, checks both its SHA-256 job pin and the registry's algorithm-labelled digest (currently SHA3-384, with reviewed legacy verification), and preflights effective dates, profile compatibility and supported requirements. Failure does not access the target or fall back to a default policy.
- The worker evaluates the exact metadata-safe report after collection. Policy-result schema 1.3.0 records the evaluator, policy/ruleset/report identities, rule decisions and PASS/FAIL/UNKNOWN/NOT_APPLICABLE, with `HOSTED_SCAN`, `LEASE_BOUND_NATIVE_SCAN` and `AUTHENTICATED_JOB_LEASE` labels. A scoped PASS never becomes PQC GREEN. Full policy text is not copied into the signed result.
- Hybrid ML-DSA-65 plus Ed25519 signing covers the new result envelope and policy decision. Inside the same tenant-isolated serializable acceptance transaction, the server reloads the immutable registered profile, independently verifies both digests and recomputes every decision over the signed report. Absent, substituted, incoherent, expired or otherwise mismatched decisions are rejected before result, receipt, job transition or audit can commit. Exact signed retry still returns the original receipt.
- Hosted policy-result JSON is capped at 1 MiB; the worker rejects an envelope that cannot fit the default 2 MiB API body budget before signing/outbox persistence. These bounds are deliberate fail-closed capacity limits, not a completeness claim.
- Policy-profile descriptive fields reject standard PEM private-key markers before registration or evaluation. This is a conservative admission guard, not a promise that arbitrary free text can be proven secret-free; administrators must not paste credentials or private material into policy metadata.

## Compatibility and rollout

Receiver configuration may list both result schemas while both job generations exist; the immutable job schema chooses the required path. Install receivers that support both generations before producing job 1.1.0. Older runners cannot lease new jobs; a deployment that removes legacy acceptance must first drain or explicitly retire historical jobs. Do not re-label old results as policy-evaluated or backfill a decision from a current profile. New registered profiles must explicitly allow job schema 1.1.0, report schema 1.5.0 and the selected ruleset. An incompatible policy/job fails closed.

## Limits

The path is locally exercised with disposable PostgreSQL, a TLS test server, synthetic source and evaluation-only static runner credentials/in-memory signing. It is not production-qualified workload identity or signing custody. The stored signed envelope contains the bounded decision but the public dashboard does not yet project it. General policy activation/assignment, composition, exceptions, certificate requirements, positive quantum readiness obligations, live rollout/HA and customer validation remain separate work.
