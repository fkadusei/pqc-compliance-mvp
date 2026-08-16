# ADR 0059: Append-only governed scan-intent dispatch

## Status

Accepted for the built PostgreSQL control-plane path; Docker-local execution of the new integration case is pending outside this restricted sandbox.

## Context

Discovery stores an authenticated normalized repository observation and an immutable `PENDING` intent, but the provider event is not authorized to choose an owner, policy, ruleset, evidence mode, execution mode, credential, or network target. Creating a job directly from that event would cross the tenant and job-authority boundaries. Updating the original intent in place would also weaken audit history and complicate retry and concurrency behavior.

A dispatch decision needs a current administrator-governed repository mapping and execution profile. The decision must create exactly one immutable job or one closed outcome, remain safe across transaction retries and concurrent dispatchers, and suppress repeated work when an asset returns to a previously dispatched state under the same policy and execution identity.

## Decision

Add an append-only dispatch configuration per tenant asset. Versions are contiguous and immutable; the greatest version is authoritative, and an `enabled=false` greatest version explicitly revokes automatic dispatch without deleting history. Configuration binds the exact integration, repository and full ref to a registered policy profile, exact ruleset, evidence policy, execution mode, engine/report compatibility, and bounded job deadline. Registration is an authenticated administrator operation; provider content has no field in this contract.

Add one immutable dispatch outcome per discovery observation. The PostgreSQL dispatcher selects an undisposed intent under tenant RLS, obtains a transaction-scoped advisory lock over the exact tenant/observation identity without requiring mutation privilege on the append-only intent, reloads and verifies the normalized observation, current asset/owner snapshot, latest configuration, and policy profile, checks effective dates and compatibility, and then atomically inserts either:

- one deterministic `ScanJob` plus `JOB_CREATED` outcome; or
- one `REJECTED` outcome with a fixed safe code.

The dispatch identity is a SHA3-384 digest over tenant, asset state, exact repository target, policy, ruleset, evidence policy, execution mode, engine/report compatibility, and deadline authority. A partial unique index and deterministic job ID suppress duplicate jobs while allowing a material governed execution-profile change to produce new work. Configuration and outcome rows are forced-RLS and INSERT/SELECT-only for the runtime role. Audit stores only bounded governed identities and fixed decisions.

Policy-profile records continue to use the closed algorithm-labelled digest registry with SHA3-384 issuance. Scan-job schema 1.0.0 still requires SHA-256 for policy/ruleset references, so the dispatcher computes a compatibility SHA-256 content identity over the verified policy document for that transport contract. This is not a downgrade fallback: both algorithm labels are explicit, SHA-256 remains an approved content digest, and unknown algorithms fail closed. A future scan-job schema revision may adopt the full digest registry without rewriting existing jobs.

## Consequences

- Provider observations remain descriptive inputs and cannot become execution authority.
- Intent, configuration, outcome, job, owner snapshot, and audit history are independently immutable.
- A crash before commit creates neither job nor outcome; a retry safely repeats the transaction. Concurrent stale snapshots close through deterministic job/outcome uniqueness and bounded serializable retry without granting `UPDATE` on intents.
- Missing, disabled, unauthorized, inactive, incompatible, and duplicate cases close with fixed codes and no raw provider or database error.
- The Docker-local test proves real PostgreSQL RLS, immutability, concurrency, policy resolution, duplicate suppression, and closed rejection; ordinary unit and race tests remain cloud-free.
- Authenticated HTTP discovery ingress, bounded dispatch retry/dead-letter operations, and scheduled stale/missing/retired reconciliation remain later slices.
