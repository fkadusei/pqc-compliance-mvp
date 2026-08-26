# ADR 0103: Bounded dashboard read projections

## Status

Accepted for incremental implementation under `PQC-044`.

## Context

The control plane has authenticated tenant-scoped assets and forced-RLS PostgreSQL storage, but no portfolio list contract suitable for a future dashboard. Returning database rows or complete stored reports would couple clients to persistence and expose unnecessary evidence. Loading a complete enterprise portfolio into a browser would create isolation, consistency and resource-exhaustion risks.

## Decision

Add versioned read-only dashboard DTOs behind authenticated user roles. The first slice exposes asset ID, name, type, platform, a minimized owner summary and server timestamps through `GET /v1/dashboard/assets`.

The second slice adds `GET /v1/dashboard/assets/{asset_id}` with current owner contact and the latest evidence summary. It copies already-authoritative PQC, classical and standards statuses, bounded coverage counts and evidence time. Native results are labelled `NATIVE_SIGNED_SCAN`/`LEASE_BOUND_HYBRID_SIGNED`; imports retain `EXTERNAL_EVIDENCE_IMPORT`/`CUSTOMER_ATTESTED`/`PARTIAL`. It does not calculate a score or freshness classification.

- Organization and actor come only from the authenticated principal.
- PostgreSQL forced RLS remains defense in depth.
- Only fixed server sort order is supported initially: case-folded asset name then asset ID.
- Page size defaults to 50 and cannot exceed 100.
- An opaque strict cursor carries only schema, server snapshot time and the last sort key. It grants no authority and is always applied inside the authenticated tenant transaction.
- If asset state changes after the cursor snapshot, the request fails with `stale_snapshot`; clients restart rather than receive a misleading mixed snapshot.
- Unknown, duplicate or malformed query parameters fail closed.
- Owner email, directory identifiers, reports, findings, CBOM, relationships, audit details and posture are excluded from the first list projection.
- Later posture/provenance fields must remain server-authored, preserve RED/YELLOW/GREEN/GRAY plus coverage/freshness, and keep native/import evidence non-equivalent.

## Consequences

The initial endpoint is an inventory foundation, not the completed dashboard query workstream. Asset detail, posture, findings, CBOM, history/comparison, relationships, provenance and audit summaries remain planned additions under `PQC-044`. Mutations remain under `PQC-046`; governed exports remain under `PQC-037` through `PQC-040`.

No new cryptographic profile, persistence dependency or database migration is introduced. Cursor values are not trusted or signed; strict validation and tenant-bound keyset queries make cursor manipulation a navigation choice, never an authorization decision.
