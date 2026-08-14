# ADR 0033: Independent classical-security and standards posture

- Status: Accepted
- Date: 2026-08-14

## Context

PQC readiness answers whether observed cryptography remains safe against a cryptographically relevant quantum computer. It does not answer whether an implementation is safe today. RSA-2048, for example, can meet the selected classical minimum while remaining quantum-vulnerable; MD5 and DES are classically unacceptable without being Shor-algorithm findings. Combining these concerns into one RED/YELLOW/GREEN field would hide the reason for a decision and make remediation unreliable.

The scanner also needs standards provenance. A broad label such as “compliant” is unsafe unless it names a profile, version, evidence, and unresolved parameters. NIST SP 800-131A Rev. 2 remains the enforced transition baseline for this slice; FIPS 186-5, SP 800-38A/38D, SP 800-52 Rev. 2, SP 800-57 Part 1 Rev. 5, the NIST SHA-1 transition publication, and FIPS 203/204/205 supply operation-specific references. Draft revisions are advisory inputs and do not silently change production decisions.

## Decision

Maintain four separate decision dimensions:

1. `readiness_status`: existing deterministic PQC readiness; unchanged.
2. `classical_posture`: present-day classical strength and construction safety.
3. `standards_compliance`: result under the explicitly named and versioned standards profile.
4. `coverage`: whether enough evidence was collected to support any GREEN result.

Collectors emit normalized observations only. The reusable engine invokes an injected `classical.Policy` after collection and suppression. The initial `NISTBaseline` annotates findings and derives aggregate classical and standards posture without changing `Finding.Status`, `QuantumRisk`, or the existing PQC policy. Report schema 1.4.0 gains optional additive objects so older stored reports remain readable; every newly generated report includes them.

The initial deterministic baseline evaluates:

- RSA, DSA, finite-field DH, and recognized elliptic-curve parameter sizes;
- MD5, SHA-1, DES, TDEA/Triple DES, RC4, AES-ECB, AES-CBC, and AES-GCM construction posture;
- certificate public-key sizes and MD5/SHA-1 signature algorithms;
- negotiated TLS protocol versions and key-establishment evidence;
- standardized ML-KEM/ML-DSA/SLH-DSA observations when present;
- private-key markers without ingesting or storing key bodies.

DISALLOWED findings take RED precedence; DEPRECATED or LEGACY_USE take YELLOW precedence; unknown parameters, review-required constructions, errors, and incomplete coverage prevent GREEN. Suppressed findings retain their annotations for audit but do not affect aggregate posture. “Acceptable” means acceptable for the observed algorithm/parameter evidence under the named profile, not proof of secure implementation or organizational certification.

## Security consequences

- A weak classical algorithm can no longer appear safe merely because it is not quantum-vulnerable.
- A classically adequate RSA or ECC finding can no longer appear quantum-safe merely because it meets today’s minimum strength.
- Policy is replaceable and testable independently from untrusted target collection, report rendering, AI, and deployment adapters.
- Unknown key size, nonce/IV behavior, protocol context, or incomplete coverage fails to GRAY/review rather than inventing compliance.
- Policy updates can change finding annotations and scan comparisons; future distributed policy bundles therefore require signatures, rollback protection, content digests, and an explicit activation workflow.

## Follow-up

Add organization overlays, operation-aware legacy-use rules, KDF/RNG and nonce/IV misuse analysis, SSH/IPsec/JWT protocol profiles, signed policy bundles, and approval/audit workflows. NIST draft publications may be shown as advisory findings but must not become enforced without a reviewed profile-version change.

## Primary references

- NIST SP 800-131A Rev. 2: <https://csrc.nist.gov/pubs/sp/800/131/a/r2/final>
- NIST FIPS 186-5: <https://csrc.nist.gov/pubs/fips/186-5/final>
- NIST SP 800-52 Rev. 2: <https://csrc.nist.gov/pubs/sp/800/52/r2/final>
- NIST SHA-1 transition announcement: <https://www.nist.gov/news-events/news/2022/12/nist-transitioning-away-sha-1-all-applications>
