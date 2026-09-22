# ADR 0206: Scanner-first delivery and evidence-based policy boundaries

Date: 2026-09-22

Status: Accepted planning and design decision; the referenced new features remain planned.

## Context

The platform reached D4D while scanner ecosystem completeness and custom cryptographic-policy execution remained limited. The user prioritized a credible scanner demonstration, inclusion of mainframe customers, explicit asset/language coverage and authoritative documentation of the recent design discussions.

## Decision

- Pause B4E and prioritize PQC-052A support definition, PQC-052B measured corpus and PQC-052C targeted improvements. D4D remains the last completed checkpoint. Resume platform qualification through an explicit priority review; unfinished deployment/source loading and release gates remain open.
- Maintain the [scanner coverage plan](../SCANNER_COVERAGE_PLAN.md) as the scope/acceptance reference for proposed languages, mainframe exports, broader asset families and collector boundaries. Catalogue expansion through PQC-056 and reuse existing workstreams instead of implying all collectors are implemented.
- Adopt the evidence/decision separation, exact executed-policy binding, uncertainty, independent named-standard results, governed lifecycle, explicit composition, expiring exceptions and reproducible assessment requirements in [cryptographic policy design](../CRYPTOGRAPHIC_POLICY_DESIGN.md). JSON registration and job selection must not be presented as custom-rule enforcement.
- Preserve source/operation/parameter observations independently of policies. AI remains optional proposal/explanation authority and cannot suppress observations, invent coverage, activate policy or set posture. Graph edges require deterministic corroboration or a separately governed human decision.
- Sensitive-store inventory remains metadata-only. Optional m-of-n is an authorization policy for precise scoped requests, not permission to retrieve key material. Provider permissions independently deny prohibited operations. Routine inventory may use bounded revocable standing authorization; exact quorum/provider choices remain open and need an implementation ADR.
- Treat the shared charter, HLD/LLD, accepted ADRs, threat model, status, traceability, backlog/roadmap and audience guides as product authorities. Conversation backups do not substitute for them.

## Consequences

No runtime, database migration, identity authority, cryptographic profile or deployment is changed by this ADR. Language order beyond the scanner-first milestone, the first mainframe/provider integration, approval thresholds and detailed policy schemas remain explicitly open. New behavior requires implementation, proportional security tests and recorded evidence before its status advances. Numbered architecture snapshots stay frozen; the maintained current architecture page follows written status.
