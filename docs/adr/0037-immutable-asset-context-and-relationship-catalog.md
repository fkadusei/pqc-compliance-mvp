# ADR 0037: Immutable asset context and reviewed relationship catalog

## Status

Accepted — 2026-08-14

## Context

Enterprise assets need ownership and business context beyond scanner inputs: consumers, dependencies, data flows, deployment placement, security services, continuity paths, and composition. Putting these fields into scanner flags or findings would couple inventory changes to scanner releases, let untrusted target content influence governance, and risk changing readiness from unverified metadata. Arbitrary graph queries, scripts, or free-form relationship types would add injection, denial-of-service, authority-confusion, and inconsistent interpretation risks.

The platform also needs to preserve history. Overwriting a relationship would make it difficult to determine what an administrator knew when a scan or decision occurred.

## Decision

Asset context is a control-plane concern separate from scan evidence. Schema 1.0.0 defines:

- immutable versioned attribute sets for bounded `organization.*` metadata;
- immutable versioned directed relationships between two existing governed assets in the same organization;
- a reviewed embedded catalog with stable type IDs, categories, forward/inverse labels, descriptions, and symmetry metadata;
- manual/import provenance, declared/verified confidence, observation time, optional HTTPS/URN reference, and validity windows; and
- deterministic SHA3-384 content identity through the shared closed crypto-agile digest registry.

The authenticated API supplies organization and actor authority. Manual provenance must identify that actor. PostgreSQL composite foreign keys and forced row-level security prevent cross-organization edges. The runtime role receives INSERT and SELECT only; changed content receives a new version rather than UPDATE. Registration and its audit event share one serializable transaction.

JSON Schema and semantic validation reject unknown fields, nested executable objects, scripts, credential-oriented keys, private-key markers, credential/query-bearing references, self-edges, unknown type IDs, unbounded attributes, and invalid chronology. Secret values remain prohibited by contract because arbitrary opaque metadata cannot prove non-secret content. No relationship endpoint performs traversal, inference, notification, scan scheduling, target authorization, or policy evaluation. Relationships never alter scanner findings, CBOM, coverage, PQC readiness, classical posture, or standards posture.

The catalog is visible through `GET /v1/asset-relationship-types` and `docs/ASSET_RELATIONSHIPS.md`. Built-in additions require a reviewed catalog/documentation/test change. Customer-defined type registration is deferred to a separate organization-namespaced, audited lifecycle rather than allowing free-form strings in this contract.

## Consequences

- Administrators and future dashboards share one visible vocabulary.
- New built-in types usually do not require database schema changes.
- Historical versions and provenance remain auditable.
- Tenant isolation and referential integrity are enforceable without a graph database.
- PostgreSQL remains the system of record; a future graph projection can be rebuilt from immutable records.
- The current exact-read API is intentionally limited. List, temporal-view, bounded-neighborhood, bulk-import, deprecation, custom-type governance, and ownership-directory workflows require separately reviewed contracts.

## Alternatives rejected

- Scanner CLI flags for every field: tightly couples acquisition and governance and creates an unmaintainable interface.
- Arbitrary JSON blobs: weak validation, ambiguous semantics, and unsafe future consumers.
- Free-form relationship type strings: spelling drift, inverse ambiguity, and policy/query confusion.
- Graph database first: adds operational complexity before the authoritative tenant and audit model is stable.
- Mutable current-state rows only: destroys historical context and weakens auditability.
