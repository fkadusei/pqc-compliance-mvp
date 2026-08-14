# ADR 0039: External evidence is normalized, provenance-labelled, and fail-closed

- Status: Accepted
- Date: 2026-08-14

## Context

Some customers cannot permit a PQCScan worker or connector to access their repositories or networks. They may already produce SARIF, CycloneDX CBOM, or PQCScan-shaped reports inside their controlled environment. Accepting a vendor's final “compliant” status would bypass our deterministic policy, and treating a narrow export as complete would create false assurance. Persisting arbitrary source payloads would also enlarge the secret, parser, and retention attack surface.

## Decision

Add a tenant-scoped Evidence Ingestion Gateway alongside—not inside—the native signed runner path.

The gateway accepts a strict, digest-bound envelope and dispatches to a reviewed format adapter. Adapters emit only normalized observations, CBOM components, bounded coverage metadata, notices, and provenance. PQCScan derives quantum, classical, and named-standards posture. External status is retained only as a labelled source claim.

Schema 1.0.0 marks all accepted uploads as `EXTERNAL_EVIDENCE_IMPORT`, `CUSTOMER_ATTESTED`, and `PARTIAL`. Imported evidence may establish RED or YELLOW, but cannot establish aggregate GREEN. Unknown rules are counted and omitted rather than dynamically interpreted. The database persists only the normalized projection and its SHA3-384 digest; it does not store the uploaded payload.

Native worker results remain separate, lease-bound, and hybrid signed. Uploading a native report through the evidence endpoint does not make it a native signed scan.

## Consequences

- Agentless customers gain useful inventory and known-risk visibility without granting scan access.
- Every result remains traceable to acquisition path, source product/version/integration, target/revision, time, trust, and immutable digests.
- External safe-only output remains GRAY until a later reviewed comparable-coverage contract exists.
- Vendor adapters require code, mappings, fixtures, and security review; customers cannot upload executable mappings or choose trust tiers.
- Larger asynchronous quarantine, importer workload identity/signatures, retention, portfolio queries, and UI badges remain later work.
