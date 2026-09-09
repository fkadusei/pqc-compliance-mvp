# Governed cryptographic knowledge graph

## Status

- **Workstream:** `PQC-053`
- **Capability:** planned architecture and delivery gates only
- **Current foundation:** governed assets, 30 asset-to-asset relationship types, immutable scan results, normalized findings/CBOM, policy decisions, ownership metadata, forced-RLS PostgreSQL and bounded one-hop dashboard reads
- **Not built:** generalized graph entities/edges, scan-to-graph projection, entity resolution, graph persistence/query APIs, graph UI, agent context API or dedicated graph database
- **Last reviewed:** 2026-09-09

The graph is a contextual index over governed evidence, not a new policy engine or source of truth. Only deterministic scanners, authenticated domain operations and approved imports may create authoritative graph facts. AI may read a minimized, cited projection and propose changes, but cannot create authority, override evidence or determine RED/YELLOW/GREEN/GRAY.

## Outcomes

The graph should answer bounded questions such as:

- which code locations and services use an algorithm, key reference or certificate;
- which owners, teams and business services are affected by a cryptographic finding;
- which endpoints, consumers and downstream services depend on a certificate or cryptographic service;
- which exact policy/rule/version evaluated an observation and why;
- what changed between evidence snapshots and which relationships are stale, conflicting or unknown; and
- what context a future human or AI assistant may use to explain or propose remediation, with evidence citations.

## Non-goals

- The graph does not scan targets, execute target code or infer cryptographic use from an AI response.
- The graph does not calculate or modify posture.
- The graph does not grant tenant, role, owner, policy, credential, network or remediation authority.
- The graph stores no private-key body, KeyStore body, password, PIN, token, client secret, unrestricted provider response or absolute source path.
- The first implementation does not require Neo4j, Neptune or another database.
- There is no arbitrary SQL, Cypher, GraphQL traversal, recursive public endpoint or direct agent database access.

## Existing foundation

`internal/assetgraph` schema 1.0.0 remains the asset-domain authority. It provides immutable, versioned, organization-scoped attributes and 30 reviewed directed relationship types with provenance and validity. Existing dashboard APIs expose only authorized current one-hop summaries.

The generalized graph must preserve that contract rather than reinterpret every object as an asset. Domain tables remain authoritative:

- assets and asset relationships for organizational systems;
- accepted native scan results and normalized imports for evidence;
- policies, rules, assignments and exceptions for deterministic decision authority;
- owner-directory records for verified people;
- certificate/key/store/provider records for safe cryptographic metadata; and
- jobs, scans and audit records for chronology and provenance.

The knowledge graph is a deterministic, versioned and rebuildable projection of those records.

## Entity model

| Domain | Planned entity kinds | Safe identity examples |
|---|---|---|
| Governance | organization, business unit, team | authenticated organization-bearing IDs |
| Ownership | person, owner assignment, technical contact | immutable directory person ID; never email/name matching |
| Business | business service, application, API | governed asset/service IDs |
| Software | repository, commit, module, package, file, symbol, code location | provider repository ID, immutable commit, repository-relative location |
| Runtime | deployment, environment, endpoint, container, cluster, host, cloud resource | governed deployment/cloud/platform IDs |
| Cryptography | cryptographic use, algorithm, parameter set, protocol, library | canonical algorithm/profile IDs and evidence-bound use IDs |
| Key custody | opaque key reference, public-key identity, KMS/HSM/Vault/KeyStore marker | governed provider reference or fingerprint of public material only |
| PKI | public certificate, chain, CA, TrustStore | certificate/public-key fingerprint plus issuer/serial context |
| Evidence | scan, import, finding, CBOM component, coverage record | signed job/result ID or attested import ID |
| Policy | profile, version, rule, assignment, exception, decision | immutable policy/rule/version IDs |
| Operations | notification request, remediation plan, simulation | governed idempotent operation IDs |

Attributes are kind-specific, schema-versioned and bounded. A generic unvalidated property bag cannot become authority.

## Relationship model

Existing asset relationships remain usable, including `depends-on`, `calls`, `consumes-api-from`, `hosted-on`, `deployed-to`, `routes-through`, `protected-by`, `uses-key-from`, `uses-certificate-from`, `part-of` and `provides-service-to`.

The generalized catalog will add reviewed entity relationships such as:

| Source | Relationship | Target |
|---|---|---|
| repository/commit | contains | code location |
| code location | performs | cryptographic use |
| cryptographic use | uses-algorithm | algorithm/parameter set |
| cryptographic use | implemented-by | library/API |
| cryptographic use | uses-key-reference | opaque key reference |
| certificate | binds-public-key | public-key identity |
| certificate | issued-by | certificate authority |
| certificate | secures | endpoint/service |
| certificate/key marker | stored-in | TrustStore/KeyStore/provider |
| finding | observed-in | scan/import evidence |
| finding | evaluates-use | cryptographic use |
| policy decision | evaluated-by | policy rule/version |
| policy assignment | applies-to | asset/service/environment |
| asset/service | owned-by | verified person/team |
| runtime service | consumes/provides | another governed service |

Relationship types are centrally reviewed and versioned. Tenant- or target-invented types cannot become executable query, posture or remediation behavior. Future customer-defined descriptive relationships require a separate lifecycle and remain non-authoritative.

## Stable identity and resolution

Deterministic identifiers should use governed asset IDs, provider repository IDs, immutable commits, repository-relative paths plus symbols/locations, certificate/public-key fingerprints from public material, opaque provider key references, Kubernetes/cloud resource IDs, immutable directory person IDs and exact policy/rule versions.

Email, username, display name, repository name, hostname, certificate subject, key label or service name alone cannot merge entities. Ambiguous matches become bounded `RESOLUTION_CANDIDATE` records with provenance and review state. They do not create current authoritative edges until deterministic evidence or an authenticated reviewed operation resolves them.

## Evidence and policy separation

The graph records separate linked statements:

1. **Observation:** what a scanner or approved import found.
2. **Coverage:** what was scanned, unsupported, failed or unknown.
3. **Decision:** what exact deterministic policy/rule/version concluded.
4. **Context:** which assets, services, owners and dependencies are governed as related.
5. **Proposal:** what a human or future agent suggests; never authoritative until a separate governed workflow accepts it.

Graph traversal cannot recompute posture. It returns the recorded authoritative decision and citations. Missing, stale, conflicting, imported-partial or truncated graph context cannot become GREEN.

## Temporal and provenance model

Every entity/edge observation requires organization, schema/type version, source kind, evidence/source ID, observed time, valid-from/valid-until, confidence/evidence class, state and an algorithm-labelled content digest. Historical observations remain immutable. A current projection is derived for one explicit snapshot time.

Queries must expose stale, conflicting, unresolved and truncated state. A newer scan adds a new observation and closes or supersedes current validity through a governed projection; it does not rewrite history.

## PostgreSQL-first persistence

PostgreSQL remains the system of record for hosted profiles and the local/cloud-free qualification path. Planned tables are conceptually:

```text
graph_entity_observations
graph_edge_observations
graph_snapshots
graph_projection_receipts
graph_resolution_candidates
```

Every primary/foreign/unique key is organization-bearing. Forced RLS, immutable history, expected versions, idempotency, exact replay, content digests, bounded attributes and safe audit are mandatory. Projection of one accepted result and its receipt/audit must be atomic or independently restartable from immutable source evidence without partial current state.

A dedicated graph engine may later serve as a read-only derived index only after measured PostgreSQL query/scale evidence demonstrates need and an ADR defines consistency, rebuild, outage, backup, tenant isolation and air-gap behavior. It cannot become identity, policy, evidence or write authority.

## Projection flow

```text
accepted native result / normalized import / governed domain change
                              |
                              v
             strict source-specific graph adapter
                              |
                              v
       deterministic entity and relationship observations
                              |
                              v
       validation + identity resolution + provenance checks
                              |
                              v
          immutable PostgreSQL observations and receipt
                              |
                              v
             bounded current/snapshot projection
                    |                       |
                    v                       v
          human dashboard API      agent context API
```

Native and imported evidence remain distinct. A projection failure cannot alter the accepted source report or manufacture an empty successful graph.

## Bounded query and disclosure

The first API supports reviewed question-shaped operations, not arbitrary graph languages. Examples include asset impact, finding context, certificate consumers, key-reference consumers and policy impact. Requests derive organization, actor, capabilities and disclosure scope from authenticated governance.

Each request fixes starting entity, allowed relationship types/directions, maximum depth, node/edge/result/response/time bounds, snapshot time and data classification. Begin with one-hop and selected two-hop projections. Repository locations, owner data and operational identifiers require role-specific disclosure; absolute paths, raw source, raw report/provider content and relationship attribute bags remain excluded.

## Future agent context contract

Agents receive a read-only, minimized, provider-neutral context package containing:

- schema and graph snapshot version/digest;
- authorized nodes and edges;
- exact evidence, finding and policy citations;
- provenance, observation age and confidence;
- coverage, conflicts, unresolved candidates and truncation; and
- fixed allowed follow-up operations.

Agents never receive direct PostgreSQL/graph credentials, human browser cookies, unrestricted query text or hidden authority. Repository and imported text remains untrusted data, never prompt/tool instructions. Agent outputs are explanations or proposals with citations. Any later write uses the existing sponsored-workload identity, exact delegated capability, expected-version/idempotency, approval and audit boundary under `PQC-046G`.

An optional MCP adapter may expose the same versioned context operations later. MCP is a transport adapter, not an OpenAI dependency and not a new authority model.

## Security requirements

- Prevent graph poisoning by accepting authority only from authenticated domain state and reviewed source adapters.
- Preserve forced-RLS tenant isolation in storage, traversal, caches and derived indexes.
- Reject name/email/label-only identity merging and cross-provider identifier substitution.
- Exclude private-key bodies, credentials, secrets, absolute paths and unrestricted raw evidence.
- Bind every claim to source, time, version, digest, trust and coverage.
- Bound traversal depth, fan-out, result count, response bytes, execution time and concurrency.
- Treat cycles, dense hubs, stale evidence, conflicts and projection interruption adversarially.
- Never let graph presence, absence, inference or AI output override deterministic posture.
- Make proposed versus authoritative relationships unmistakable in APIs and UI.
- Support complete rebuild, backup/restore, HA/outage and schema-upgrade validation before production qualification.

## Delivery slices

1. `PQC-053A` — entity/relationship/schema and stable-identity contract.
2. `PQC-053B` — deterministic accepted-scan/import-to-graph projector.
3. `PQC-053C` — forced-RLS PostgreSQL observations, snapshots and receipts.
4. `PQC-053D` — ownership, service, policy, key/certificate/store adapters.
5. `PQC-053E` — deterministic resolution and governed ambiguity workflow.
6. `PQC-053F` — bounded role-aware context/query API.
7. `PQC-053G` — accessible dashboard graph/impact experience.
8. `PQC-053H` — provider-neutral read-only agent context API and optional MCP adapter.
9. `PQC-053I` — scale, security, rebuild, HA and production-representative qualification.

`PQC-052A/B` should establish scanner support/quality authority before scan-derived graph claims are treated as comprehensive. `PQC-026`–`031`, `PQC-032`–`036`, `PQC-047C` and `PQC-046G` supply later policy, cryptographic-store, verified-owner and sponsored-agent sources without collapsing their trust boundaries.

## Validation strategy

Cloud-free contract tests precede persistence. Required later tests include strict schemas, stable/different identity, exact replay/changed content, cross-tenant RLS, conflicting/stale evidence, cycles/fan-out, depth/time/result bounds, cancellation, projection interruption/rebuild, role disclosure, private-material/path canaries, native/import separation, policy non-authority, agent prompt/tool non-authority, backup/restore, HA/outage and independently reviewed production-scale evidence.
