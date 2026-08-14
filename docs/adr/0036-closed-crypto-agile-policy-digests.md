# ADR 0036: Closed crypto-agile policy-profile digests

## Status

Accepted — 2026-08-14

## Context

Policy profiles need a stable content identity for immutable registration, exact retry, conflict detection, audit, and future signed activation. SHA-256 is standardized, interoperable, and not exposed to Shor's RSA/ECC break, but fixing the storage and validation contract to one hash would contradict the platform's crypto-agility objective. Allowing a tenant to provide an arbitrary algorithm name would create downgrade, algorithm-confusion, parsing, and inconsistent-verifier risks.

The digest is not a signature or authentication mechanism. Future bundle authenticity and publisher provenance require the separately designed all-of hybrid/PQC signature envelope. Private keys are never part of profile digest computation or storage.

## Decision

New policy-profile registrations use deterministic SHA3-384 over the validated normalized profile representation. External encodings are lowercase `algorithm:hex` values. A closed registry accepts exactly:

- `sha256` with a 32-byte output, for immutable legacy verification;
- `sha384` with a 48-byte output;
- `sha3-384` with a 48-byte output and as the issuance default; and
- `sha3-512` with a 64-byte output.

MD5, SHA-1, arbitrary names, truncation, uppercase/non-hex values, incorrect lengths, and fallback to another algorithm are rejected. Callers registering profiles cannot choose the issuance algorithm; the server owns the default. Controlled migration and tests may explicitly compute an allowlisted algorithm.

Verification parses the algorithm from the stored immutable digest and recomputes only that algorithm. Consequently, an exact retry of content stored with SHA-256 remains idempotent after the default changes. Existing profile identity is never silently rehashed or rewritten. A new digest default applies only to newly registered records.

Migration 007 expands the PostgreSQL constraint rather than editing already-applied migration 005. The same allowlist is represented in the embedded and documented JSON schemas. Future signed activation claims must bind the digest algorithm and value, canonicalization/schema version, organization, profile ID/version, publisher authority, and activation sequence under domain separation.

## Consequences

- The system can increase digest strength without invalidating historical audit records.
- Algorithm selection cannot be used by a tenant to downgrade new registrations.
- SHA3-384 provides a larger generic quantum security margin and SHA-2/SHA-3 construction diversity while remaining a NIST-standardized digest.
- Multiple algorithms make text length variable, so every boundary must parse the label and enforce the exact output size.
- The same content can have different valid digests during a controlled transition; profile identity remains `(organization_id, id, version)`, and future dual-digest aliases require an explicit schema rather than silent rewriting.
- Digest agility does not replace hybrid signatures, authenticated publisher authorization, rollback protection, or approved cryptographic-module requirements.

## Follow-up

Define a versioned canonical signed-payload format and hybrid-signed policy bundle. Add reviewed algorithm lifecycle metadata (`approved`, `legacy-verify-only`, `disallowed`) before administrators can configure organization-specific algorithm policy. Deprecation must be server-controlled, audited, fail closed, and preserve verification of immutable historical evidence.
