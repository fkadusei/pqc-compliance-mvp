# ADR 0057: Transactional discovery observation outbox

## Status

Accepted.

## Context

Authenticated discovery can observe a changed immutable repository target before a scan job is safe to create. A job also requires governed policy, ruleset, evidence mode, execution mode, owner snapshot, and target authorization. Persisting the observation without durable work can lose a scan; creating a job directly from provider input lets an untrusted event choose authority it does not possess.

## Decision

Persist each normalized repository observation in PostgreSQL under forced row-level security. Within one serializable tenant transaction, take a delivery-scoped advisory lock, lock the governed asset row, enforce exact delivery replay and asset chronology, and insert the immutable observation. For `NEW` and `CHANGED`, insert one immutable `PENDING` scan intent keyed by the observation digest in the same transaction. `UNCHANGED` and exact replay create no intent.

The intent contains only tenant, asset, observation/state digests, reason, state, schema version, and creation time. It cannot contain or select policy, ruleset, execution mode, owner snapshot, provider credential, clone URL, or network location. A later governed dispatcher performs that resolution and idempotent job creation.

The runtime role receives only `SELECT` and `INSERT`; update and delete are revoked. PostgreSQL stores normalized metadata and labelled SHA3-384 digests, never raw provider bodies, signatures, credentials, source code, findings, or private keys.

## Consequences

- Observation and work intent cannot commit independently.
- Concurrent duplicate deliveries produce one acceptance and exact replays thereafter.
- Immutable rows preserve auditability; dispatch state transitions need a separately reviewed lifecycle design.
- Throughput is serialized per governed asset, while unrelated assets proceed independently.
- Production HTTP authentication, rate limiting, backpressure, governed dispatch, and stale/missing/retired scheduling remain separate boundaries.
