# ADR 0103: Bounded dashboard read projections

## Status

Accepted and implemented under `PQC-044`.

## Context

The control plane has authenticated tenant-scoped assets and forced-RLS PostgreSQL storage, but no portfolio list contract suitable for a future dashboard. Returning database rows or complete stored reports would couple clients to persistence and expose unnecessary evidence. Loading a complete enterprise portfolio into a browser would create isolation, consistency and resource-exhaustion risks.

## Decision

Add versioned read-only dashboard DTOs behind authenticated user roles. The first slice exposes asset ID, name, type, platform, a minimized owner summary and server timestamps through `GET /v1/dashboard/assets`.

The completed read foundation adds `GET /v1/dashboard/assets/{asset_id}` with current owner contact and latest evidence; paginated findings, CBOM, immutable history, direct one-hop relationships and minimized audit summaries; exact evidence comparison; and a server-computed portfolio summary. It copies already-authoritative PQC, classical and standards statuses plus bounded coverage and evidence time. Native results are labelled `NATIVE_SIGNED_SCAN`/`LEASE_BOUND_HYBRID_SIGNED`; imports retain `EXTERNAL_EVIDENCE_IMPORT`/`CUSTOMER_ATTESTED`/`PARTIAL`. It does not calculate a score or an ungoverned freshness classification. ADR 0108 later advances only asset detail to schema 1.1.0 with reviewed enterprise context and bounded algorithm inventory; the cursor/pagination contracts in this ADR remain 1.0.0/1.1.0 as specified.

- Organization and actor come only from the authenticated principal.
- PostgreSQL forced RLS remains defense in depth.
- Only fixed server sort order is supported: case-folded asset name then asset ID. Inventory filters are a closed allowlist for exact asset type, case-folded platform/owner team, evidence source and the three authoritative status dimensions.
- Page size defaults to 50 and cannot exceed 100.
- Opaque strict cursors bind resource, server snapshot, asset/evidence identity, normalized filters and the relevant continuation key. A cursor cannot cross endpoints, assets, evidence versions or filter sets. It grants no authority and is always applied inside the authenticated tenant transaction.
- If asset/evidence state changes after the cursor snapshot, the request fails with `stale_snapshot`; clients restart rather than receive a misleading mixed snapshot. Immutable history, relationship and audit pages query the fixed snapshot and stable keyset.
- Unknown, duplicate or malformed query parameters fail closed.
- Inventory schema 1.1.0 adds a minimized latest-evidence posture/provenance summary but still excludes owner email, directory identifiers, evidence IDs, reports and artifact bodies.
- `GET /v1/dashboard/portfolio-summary` computes exact tenant-wide counts on the server, including explicit `no_evidence`; the browser must not infer organization posture from a partial page.
- Separate findings and CBOM endpoints page sanitized latest-evidence items. The original artifacts endpoint remains a bounded maximum-100 preview for compatibility.
- History comparison resolves exact same-asset evidence references directly rather than limiting selection to the first history page. Cross-source comparisons remain `NON_EQUIVALENT_ACQUISITION`.
- Relationship traversal remains direct and one hop. Audit continues to omit raw details and actor identifiers.

## Consequences

The bounded read foundation under `PQC-044` is complete and locally qualified. Free-text search, arbitrary sorting/query languages, recursive graph traversal, raw audit/actor detail, private evidence, source locations, remediation text, saved views and mutations remain excluded. A policy- or schedule-derived freshness classification is deliberately deferred; evidence time and coverage/visibility remain explicit until governance defines the classification. Frontend/session decisions remain under `PQC-042`/`PQC-043`, mutations under `PQC-046`, and governed exports under `PQC-037` through `PQC-040`.

No new cryptographic profile, persistence dependency or database migration is introduced. Cursor values are not trusted or signed; strict resource/query binding, fixed snapshots and tenant-bound keyset queries make cursor manipulation a navigation choice, never an authorization decision.
