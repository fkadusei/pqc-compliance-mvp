# Dashboard reference review

## Purpose and authority

The local `CryptoAgility Command` prototype was reviewed as product-design inspiration only. It is not a PQCScan specification, implementation dependency, policy source, or frontend selection. PQCScan's charter, deterministic engine, authenticated control plane, schemas and ADRs remain authoritative.

## Patterns worth retaining

- Separate organization, board, analyst, relationship and policy-oriented views for different audiences.
- Drill-down KPI cards, portfolio filters, owner/platform context, expiration visibility and explicit mock/evaluation labels.
- Relationship and blast-radius exploration when every edge is bounded, provenance-labelled and non-authoritative.
- Clear dark/light presentation and human-readable explanations alongside status.

These patterns may influence future `PQC-045` and `PQC-047` presentation work only after `PQC-044` supplies authenticated bounded projections.

## Patterns explicitly rejected

- Browser-side compliance scoring, readiness classification, regulatory evaluation or weighted averages.
- Three-state posture that omits GRAY, coverage, freshness or failure.
- A single broad "compliant" label that merges PQC, classical, standards and evidence dimensions.
- Asset or portfolio persistence in browser local storage; only non-sensitive preferences such as theme may be stored there.
- Loading, filtering, sorting or graphing an unbounded tenant portfolio in browser memory.
- Direct browser asset mutations or exports without strict server authorization, idempotency, audit and governed export contracts.
- Treating a relationship count as verified blast radius without provenance, validity, truncation and uncertainty.

## PQCScan adoption rule

Reference ideas are adopted only when they preserve server-derived tenant/actor/role authority, deterministic posture, native/import non-equivalence, private-evidence minimization, strict pagination and resource bounds, accessible non-color labels, local/cloud-free operation and SaaS/on-premises/air-gap portability. The browser never connects to PostgreSQL or becomes a policy, scan, provider, credential or remediation authority.
