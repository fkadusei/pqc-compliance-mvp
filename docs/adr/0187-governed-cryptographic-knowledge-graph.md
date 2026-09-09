# ADR 0187: Governed cryptographic knowledge graph

## Status

Accepted as planned architecture for `PQC-053`. No generalized graph schema, migration, projector, query API, UI, agent adapter or graph database is implemented by this ADR.

## Context

Future users and AI agents need context connecting algorithms, cryptographic uses, code locations, libraries, opaque key references, public certificates, endpoints, services, ownership, policy decisions, evidence and historical change. The current asset graph already provides 30 reviewed asset-to-asset relationships, immutable provenance/validity, forced-RLS persistence and bounded one-hop reads, but algorithms, code, findings, policy and key/certificate facts are not first-class graph entities.

An unconstrained knowledge graph would create serious risks: target or imported text could poison identity/ownership relationships; name-based merging could cross tenants or people; private key/credential/source data could leak; recursive traversal could exhaust services; a graph or AI inference could be mistaken for deterministic posture; and a SaaS-only graph dependency could break on-premises and air-gapped profiles.

## Decision

Create a future generalized cryptographic evidence graph as a deterministic, versioned and rebuildable projection of authoritative domain records. Domain stores remain source of truth. Observations, coverage, policy decisions, governed business context and human/agent proposals remain distinct entity/edge classes with exact provenance, chronology, trust, confidence, validity and content identity.

Use PostgreSQL first with organization-bearing keys, forced RLS, immutable observations, snapshot/projection receipts, bounded typed attributes, expected-version/idempotency behavior and safe audit. Do not add Neo4j, Neptune or another graph database until measured scale/query evidence proves need; any future graph engine is a read-only derived index with complete rebuild and cannot hold identity, policy, evidence or write authority.

Only deterministic scanners, authenticated domain operations and reviewed import adapters may create authoritative graph observations. Stable IDs come from governed/provider identifiers, immutable commits, public certificate/key fingerprints, opaque provider references, immutable directory person IDs and exact policy/rule versions. Email, username, display name, hostname, certificate subject, key label and service/repository names cannot independently merge entities. Ambiguity creates a non-authoritative review candidate.

Expose only fixed, role-aware, resource/depth/count/time/response-bounded context operations. No public arbitrary query language, recursive traversal, direct database access or browser-side graph inference is permitted. Absolute paths, raw source/report/provider bodies, private-key/KeyStore bodies, credentials, PINs, tokens and secrets are excluded.

Future AI agents consume the same provider-neutral, read-only, snapshot/digest-bound context API as other approved clients. Responses include evidence/policy citations, provenance, staleness, coverage, conflicts and truncation. AI cannot create authoritative graph facts or RED/YELLOW/GREEN/GRAY. Agent proposals require separate sponsored workload identity, exact delegated capability, approval, version/idempotency controls and audit. An optional MCP layer is only a transport adapter and introduces no model-provider dependency.

## Consequences

The approach reuses current PostgreSQL, evidence, policy, asset and dashboard boundaries; supports SaaS, dedicated, BYOC, on-premises and air-gapped profiles; and allows a later optimized index without product forks. It also requires explicit entity/edge schemas, temporal resolution, projection/rebuild operations, disclosure policy, scale controls and qualification before agents can rely on it.

`PQC-052A/B` must establish support-matrix and ground-truth quality for scanner-derived claims. Policy, cryptographic-store, verified-owner and sponsored-agent sources remain separate workstreams. The detailed design and nine delivery slices are maintained in [Governed cryptographic knowledge graph](../CRYPTOGRAPHIC_KNOWLEDGE_GRAPH.md).
