# ADR 0035: Immutable registration-only policy profiles

## Status

Accepted — 2026-08-14

## Context

Organizations may need NIST, BSI, ANSSI, other regional, industry, and internal cryptographic policies. The existing engine has an injected policy interface, but the control plane had no safe profile document, registry, or audit boundary. Allowing uploaded code, regular expressions, query languages, templates, or mutable thresholds would create code-execution, denial-of-service, cross-tenant, silent-downgrade, and audit-rewrite risks.

## Decision

Policy profile schema 1.0.0 is a strict, bounded, non-executable document. It has an immutable lowercase ID and version; named issuer and authority type; advisory or enforced mode; jurisdiction and industry applicability; UTC effective/expiry dates; HTTPS or URN source provenance; exact engine/job/report/ruleset compatibility gates; and at most 1,000 typed rules.

Rules select only bounded normalized asset types, scanner IDs, CryptoDB rule IDs, algorithms, and the closed `CryptoOperation` enum. Requirements come from a closed set: deny, minimum key bits, minimum KDF iterations, minimum tag bits, allowed TLS versions, certificate validity, certificate key usage, and known operation context. Violation outcomes cannot claim ACCEPTABLE. Unknown fields and invented operations fail validation.

PostgreSQL stores the complete validated JSON plus its deterministic algorithm-labelled digest under `(organization_id, id, version)`. New profiles use SHA3-384 and a closed registry preserves verification compatibility for SHA-256 plus reviewed SHA-384/SHA3-512 migration targets; ADR 0036 defines the downgrade boundary. Forced row-level security applies. The runtime role receives SELECT and INSERT only; UPDATE, DELETE, and activation are unavailable. Organization-issued profiles must name the authenticated organization as issuer. Registration and its actor are audited. Exact retries return the original record even when a legacy digest algorithm was used; changed content under the same identity conflicts.

Authenticated organization administrators may register and read only profiles issued by their own organization. They cannot impersonate a platform, regional, or industry authority; those authorities require the later trusted signed-publisher path. Every response says `REGISTERED`; schema 1.0.0 has no ACTIVE state. Registration does not change scanner evaluation, attach the profile to a job, or represent compliance.

## Consequences

- Regional and organization policy documents can be represented and audited without executing tenant content.
- Mutable policy history and silent threshold replacement are prevented.
- Advisory-versus-enforced intent and compatibility are explicit before activation work begins.
- Profile composition, precedence, deterministic evaluation, exceptions, signed bundle distribution, activation/retirement, and job binding remain separate reviewed changes.
- Official profiles require publisher provenance and expert/legal review; the product must not imply that schema-valid content is an authoritative standard.

## Follow-up

Define immutable profile-set composition that preserves per-profile results rather than collapsing them. Add a deterministic evaluator over normalized facts, signed hybrid/PQC bundle verification, staged activation/rollback protection, authenticated approvals, and job/result digest binding. Only then may registered profiles affect scan decisions.
