# ADR 0112: Separately authorized history, comparison, and relationship views

## Status

Accepted and built for `PQC-047B` in source version 0.51.0. The bounded views are cloud-free browser tested and locally qualified through the evaluation browser-session/BFF/control-plane/forced-RLS PostgreSQL path. Production delegated identity, assigned-owner scope, complete browser qualification, and signed packaging remain open.

## Context

ADR 0103 already built safe control-plane projections for immutable evidence history, exact same-asset comparison, and current direct relationships. ADR 0107 deliberately exposed only three BFF reads while the first frontend integration was established. The browser therefore could show current asset evidence but could not answer how posture changed or which governed systems directly relate to the asset.

Exposing these projections must not turn the BFF into a general proxy, grant relationship access merely because a user can read basic asset identity, let a cursor authorize another resource, recreate acquisition equivalence in React, or permit recursive graph traversal. History may include native signed scans and customer-attested imports whose absence-of-findings meaning is not equivalent.

## Decision

### Six-operation closed BFF allowlist

The existing three operations remain and three exact reads are added:

1. `GET /v1/dashboard/assets/{asset_id}/history`;
2. `GET /v1/dashboard/assets/{asset_id}/history/compare`; and
3. `GET /v1/dashboard/assets/{asset_id}/relationships`.

There is still no arbitrary host, method, path, header, body, graph depth, query language, evidence body, or relationship attribute forwarding. History and relationships accept only optional canonical `limit` and `cursor`. Comparison requires exactly the two closed source kinds and two bounded evidence identifiers. Duplicate, empty, unknown, oversized, encoded-path-ambiguous, malformed, or traversal-shaped input fails before upstream access.

The evaluation dashboard reader constructs the only upstream paths and retains its exact organization and server-only credential. Redirect, media, body, status, tenant, and production-to-evaluation fallback closure remain unchanged.

### Separate server capabilities

Two capabilities are added to the existing closed role matrix:

- `evidence-history-read` authorizes history and comparison; and
- `relationship-read` authorizes direct relationships.

Organization administrators and security analysts receive organization scope for both. Auditors receive minimized history/comparison access but no relationship access. Executives, platform operators, and unassigned asset owners receive neither. Every denial occurs after current session/governance/custody validation and before the control-plane reader is called. Route visibility in React grants no authority.

### Strict response interpretation

The generated OpenAPI client references the existing history, comparison, and relationship schema 1.0.0 contracts. Runtime validators independently require:

- maximum 100 records per response, exact total/truncation/cursor shape, deterministic server order, bounded identifiers, closed provenance/trust/visibility/status values, and native/import consistency;
- same-asset chronological comparison, server-consistent acquisition-equivalence reason, and exact status-change booleans; and
- current one-hop relationship direction, catalog label/type, related governed asset, provenance/confidence, validity, and stable type/ID order.

The comparison validator checks internal consistency to detect substituted responses. React displays the server fields verbatim and does not decide equivalence or calculate posture. A native/import pair is explicitly labelled non-equivalent. Missing history or relationships remains an empty context state, not GRAY or GREEN.

### Bounded frontend state

History and relationship pages request 20 records at a time and retain at most five pages. Superseded requests remain cancellable through TanStack Query. Users may choose two already loaded history references; the BFF and control plane independently resolve the exact same-asset records. Relationships link to one related asset but do not recursively fetch or render another hop.

No source path, snippet, semantic fact, finding body, report JSON, relationship attribute, actor identity, raw audit detail, remediation, credential, private-key material, or target-controlled HTML enters these views.

## Alternatives considered

### Add history and relationships to asset detail

Rejected. It would combine independently authorized data, defeat pagination, increase every detail response, and obscure distinct unavailable/forbidden states.

### Use `asset-read` for every context view

Rejected. Basic asset visibility does not imply technical history or architecture-relationship authority, especially for auditors, executives, and future assigned owners.

### Compute comparison in React

Rejected. The browser does not own acquisition equivalence, chronology, evidence resolution, or posture interpretation.

### Render a recursive graph

Rejected. Recursive traversal broadens disclosure and resource authority. This slice is a table-first direct one-hop view only.

## Consequences

- Security analysts can now understand direct dependencies and posture changes from bounded authorized context.
- Auditors can review minimized immutable history and comparison without gaining relationship access.
- The local PostgreSQL/BFF lifecycle proves native/import non-equivalence and direct relationships through the real APIs; the pinned browser suite proves request closure, accessibility, and no browser authority.
- No database migration, report schema change, posture rule, product cryptographic primitive, collector authority, scan trigger, graph database, or remediation authority is introduced.
- Owner-directory verification and notification-request handoff remain `PQC-047C`. Production delegated service identity, assigned-owner authorization, supported-browser/manual accessibility/performance qualification, and signed deployment remain separate work.
