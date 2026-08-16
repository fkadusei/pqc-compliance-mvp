# ADR 0065: Collector telemetry and governed failed-run recovery

- **Status:** Accepted
- **Date:** 2026-08-16

## Context

ADR 0064 created authenticated immutable collector runs and closed coverage, but administrators had no safe operational projection and a failed run could be retried only by waiting for normal cadence. Exposing raw provider errors or letting an operator reopen or edit a run would weaken provenance, tenant isolation, and administrator-owned scope.

## Decision

Add three organization-administrator operations. A fixed 24-hour telemetry response contains only aggregate run/recovery counts and allowlisted failure-code counts; it contains no identifiers. Exact-run inspection requires a caller-supplied run ID and returns only closed state, lifecycle timestamps, failure code, and recovery eligibility. Recovery accepts a strict idempotency ID and one fixed reason code.

Recovery never mutates or reopens the source. The PostgreSQL serializable transaction requires an immutable FAILED outcome, permits one recovery per source run, rejects changed replays, reloads the latest lifecycle and dispatch governance, rejects attempts before the administrator cadence is due, retirement, or changes to integration/scope/repository/ref, rejects overlapping active authority, and appends one fresh five-minute authority for the same collector. A lost lease response is safe because the collector lease path returns its exact existing active authority. Migration 021 stores only immutable recovery identity, fixed codes, actor, run references, and time under forced RLS with INSERT/SELECT-only runtime grants.

## Consequences

- Aggregate telemetry remains safe for authenticated operational use and cannot become posture authority.
- Exact inspection and recovery remain tenant-scoped administrator actions with immutable audit.
- Recovery cannot change target, cadence, policy, credentials, collector, or evidence semantics.
- Failed, expired, missing, partial, or recovered evidence cannot become GREEN without a later complete observation and deterministic policy evaluation.
- Production authenticated telemetry transport, distributed rate enforcement, packaging, HA, and live recovery drills remain separate qualification work.

## Rejected alternatives

- Returning provider errors, payloads, repository/asset labels, credentials, signatures, or source details in aggregate telemetry.
- Updating a failed outcome, extending an expired authority, or deleting run history.
- Allowing operators to supply replacement scope, repository, ref, collector, credential, schedule, policy, or execution authority.
- Adding a mutable retry flag or a new queue service instead of an append-only PostgreSQL transaction.
