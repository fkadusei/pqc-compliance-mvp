# ADR 0034: Bounded operation-aware classical policy

- Status: Accepted
- Date: 2026-08-14

## Context

Algorithm names alone are not sufficient for a safe classical-security decision. SHA-1 signature generation and bounded verification of an existing signature have different transition treatment. A weak RSA key used for new signing is not equivalent to verification of a historical signature. TDEA encryption must not inherit a legacy exception intended only for decrypting existing data. Conversely, source naming that suggests a non-security checksum does not prove that no authorization, integrity, or identity decision depends on the digest.

Static analysis also has sharp limits. It cannot generally prove runtime key provenance, nonce uniqueness across processes, constant-time verification, certificate deployment, password entropy, or whether a variable is reachable in production. Treating an inferred operation as certain would create a false-compliance path.

## Decision

Keep operation inference and standards evaluation inside the deterministic `internal/classical` policy boundary. Collectors continue to emit normalized observations rather than compliance claims.

Each classical assessment carries one value from a bounded operation vocabulary plus `LOW`, `MEDIUM`, or `HIGH` inference confidence. The vocabulary includes key generation, signing, verification, encryption, decryption, legacy read, hashing, explicitly named non-security checksum, message authentication, key derivation, random generation, nonce generation, key establishment, transport protection, certificate validation, private-key storage, and unknown. Target text cannot create new operation names or executable behavior.

The `NISTBaseline` implements a backward-compatible contextual policy interface. The reusable engine supplies the report completion time for certificate validity decisions; older injected policy implementations retain the original interface. Direct policy evaluation without a time skips time-sensitive decisions rather than reading the process clock.

The enforced profile revision is `SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0`. It applies these initial operation-aware decisions:

- SHA-1 signature generation is disallowed; verification is `LEGACY_USE`; named non-security checksum evidence is `REVIEW_REQUIRED`, not automatically acceptable.
- RSA below 2048 bits is disallowed for generation and new protection; explicitly observed verification is `LEGACY_USE`.
- TDEA and AES-CBC decryption are legacy-read contexts; new TDEA protection remains disallowed and CBC still requires independent authentication and IV review.
- PBKDF2 below the enforced SP 800-132 floor is disallowed. Meeting that floor remains review-required because current work factor, salt, PRF, password purpose, and threat model are not all established statically.
- Security-sensitive use of a recognized general-purpose PRNG and an inline zero/static nonce or IV are disallowed. CryptoDB context predicates prevent unrelated simulation random use or ordinary buffer allocation from becoming findings.
- HMAC decisions remain review-required until hash, key strength, truncation, and protocol context are established. HMAC-MD5 is disallowed.
- AES-GCM tags below the product's conservative 96-bit floor are disallowed; otherwise algorithm-level acceptability does not claim nonce uniqueness or correct tag verification.
- Public-certificate collectors add bounded UTC validity and key-usage facts. The policy compares validity to the injected report time and checks an explicit TLS leaf key-usage extension without reading private keys.

CryptoDB 1.5.0 adds reviewed `context_any` predicates and identifier-bounded `call_tokens` alongside PBKDF2, HMAC, general-purpose PRNG, static nonce/IV, and GCM parameter evidence. Report schema 1.4.0 gains optional operation fields, preserving validation of older stored reports.

## Security consequences

- Legacy exceptions are based on explicit bounded evidence and never on user-selected scanner flags.
- Unknown or ambiguous context resolves to review/GRAY instead of GREEN.
- Context matching is deterministic and non-executable; it cannot introduce target-controlled regular expressions, templates, scripts, or queries.
- Certificate time evaluation is reproducible from `generated_at`, not the database or viewer's current clock.
- Operation inference is not interprocedural proof. Findings disclose confidence and wording avoids claiming runtime safety.
- The policy revision changes whenever enforced semantics change, preventing silent reinterpretation under an unchanged profile identifier.

## Follow-up

Add approved organization policy-profile contracts before configurable thresholds. Expand structured parameter extraction for KDF salts/PRFs, MAC truncation, AEAD nonce flow, certificate extended-key usage, and algorithm-specific generation/verification APIs. Interprocedural dataflow must remain bounded, language-specific, testable, and incapable of executing target code.

## Primary references

- NIST SP 800-131A Rev. 2: <https://csrc.nist.gov/pubs/sp/800/131/a/r2/final>
- NIST SP 800-132: <https://csrc.nist.gov/pubs/sp/800/132/final>
- NIST SP 800-38D: <https://csrc.nist.gov/pubs/sp/800/38/d/final>
- NIST SP 800-90A Rev. 1: <https://csrc.nist.gov/pubs/sp/800/90/a/r1/final>
- NIST SP 800-90C: <https://csrc.nist.gov/pubs/sp/800/90/c/final>
- NIST SP 800-57 Part 1 Rev. 5: <https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final>
