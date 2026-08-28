# ADR 0108: Bounded enterprise context and cryptographic algorithm inventory

## Status

Accepted and built for `PQC-047A`. The asset-detail 1.1.0 projection is locally qualified through deterministic fixtures and the evaluation browser-session/BFF/control-plane/forced-RLS PostgreSQL path. Relationship presentation is subsequently built under ADR 0112. Production delegated identity, directory verification, complete browser qualification and matched packaging remain open.

## Context

The authenticated dashboard showed asset identity, owner contact, three posture dimensions, evidence provenance and coverage, but did not visibly answer which cryptographic algorithms were reported for an asset. The control plane already retains normalized findings and CBOM components in accepted native reports and reviewed imported evidence. It also retains immutable organization asset attributes with provenance and validity. Sending complete reports, raw semantic facts, paths, snippets, arbitrary attributes or unbounded CBOM records to the browser would violate minimization and resource boundaries.

Algorithm inventory must not become a second policy engine. Native signed findings and customer-attested imports are not equivalent. A CBOM declaration can show that a component declares an algorithm but cannot prove active use. Suppressed findings remain inventory evidence but cannot silently re-enter active posture counts.

## Decision

### Preserve the three-operation BFF boundary

The existing asset-detail operation is extended instead of adding an arbitrary artifacts proxy. The browser still has exactly portfolio summary, bounded asset page and exact asset detail. Session, current principal, role, organization, path and upstream authority are unchanged.

Asset detail advances from schema 1.0.0 to 1.1.0. Existing portfolio, cursor, finding, CBOM, history, relationship and audit schemas remain unchanged. This is a deliberate transmitted-contract change; the generated TypeScript client and strict runtime decoder require the new version and fail closed on legacy or substituted shapes.

### Server-authored algorithm inventory

The control plane projects algorithms only from the latest already-authorized native report or normalized import. It combines:

- normalized findings, labelled `OBSERVED_FINDING`; and
- component algorithm declarations, labelled `CBOM_DECLARATION`.

Each unique canonical algorithm contains sorted bounded categories, reported uses, evidence bases, total detections, separately counted suppressed detections and the server-supplied RED/YELLOW/GREEN/GRAY finding counts. The projection does not calculate an asset status or choose a worst status. Active posture counts exclude suppressed findings; the detection and suppression totals remain visible.

The response is sorted deterministically and capped at 100 unique algorithms while retaining exact total and truncation state. Inputs, unique algorithms, per-component declarations, categories, uses, strings and counts have hard limits. Invalid persisted evidence closes the detail request. File paths, source snippets, evidence text, semantic facts, remediation, private-key material and complete report/CBOM bodies are excluded.

Native versus imported trust remains on the enclosing evidence record. An imported algorithm claim therefore remains visibly `EXTERNAL_EVIDENCE_IMPORT`, `CUSTOMER_ATTESTED` and `PARTIAL`; it cannot masquerade as scanner-verified inventory. A CBOM-only algorithm explicitly states that use is not proven.

### Reviewed enterprise context projection

The dashboard reads only the latest currently valid, digest-verified immutable attribute-set version. It exposes a closed list:

- application ID;
- business criticality;
- business unit;
- data classification;
- environment;
- regions; and
- service ID.

All other `organization.*` attributes remain server-side by default. The response retains attribute-set version, manual/import provenance kind, declared/verified confidence, observed time and validity. It deliberately omits provenance source ID, reference, actor identity and arbitrary values. A reviewed field with the wrong type fails closed; a valid attribute set containing no reviewed fields produces no enterprise-context object.

Owner contact is labelled as `GOVERNED_ASSET_RECORD` and explicitly `NOT_DIRECTORY_VERIFIED`. This prevents the current record from implying a directory check that has not occurred.

### Browser behavior

The browser validates the complete 1.1.0 object at runtime before rendering. It verifies fixed owner authority, context field vocabulary/order/type/chronology, inventory bounds/order/uniqueness, evidence-basis vocabulary, suppression arithmetic and conservation of active finding counts. Unknown or malformed fields become the existing generic unavailable state.

The asset page displays the reviewed context and a table of algorithm, category, use, evidence basis, detection/suppression totals and all four server counts. It formats only authorized strings through React text rendering and contains no HTML execution or posture aggregation.

## Alternatives considered

### Let the browser request the stored report

Rejected. Reports contain paths, snippets, semantic facts, remediation and other evidence that is unnecessary for this view.

### Expose every organization attribute

Rejected. The general extension registry can contain organization-specific data that has not been reviewed for broad browser disclosure.

### Infer algorithms from findings in React

Rejected. It would duplicate normalization, permit inconsistent counts across partial pages and move evidence interpretation into the presentation boundary.

### Treat CBOM declarations as observed use

Rejected. Dependency and component declarations do not prove execution or cryptographic use.

### Parse raw semantic facts for key sizes in this slice

Rejected for this slice. Semantic facts include detector-specific content. ADR 0109 later adds an independently reviewed typed allowlist at the deterministic evaluator boundary rather than forwarding or heuristically displaying raw facts.

## Consequences

- Users can now see which normalized algorithms the latest evidence reports for each asset and how those claims were obtained.
- Reviewed enterprise context becomes useful without turning arbitrary metadata into browser content, scan authority or policy input.
- No database migration, new product cryptographic use, scanner behavior, policy decision or BFF operation is introduced.
- At this decision boundary, key sizes, curves and protocol parameters were shown only when already part of a canonical algorithm name. ADR 0109 later supplies the separate typed projection.
- Full paginated findings/CBOM/history/relationship experiences, directory verification, notifications and production browser qualification remain open. The separately bounded styling polish was completed later under `PQC-045C` without changing this projection.
