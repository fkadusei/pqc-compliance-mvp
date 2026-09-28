# ADR 0225: Scoped positive quantum-evidence preview

Date: 2026-09-28
Status: accepted; built and locally tested, not production qualified

## Context

ADR 0217 correctly removed default quantum GREEN. A post-quantum algorithm name in source, one hybrid TLS exchange, collector counts, and a selected organization-policy PASS each have different meanings. None alone proves that an entire service is quantum-ready. We need an executable positive-evidence vocabulary without weakening report 1.5, hybrid-signed result acceptance, or the separation between key establishment and authentication.

## Decision

- Add `pqcscan quantum-evidence --report FILE` as a local, read-only preview over one strictly validated report-1.5 JSON file. The fixed `quantum-positive-evidence-v1` contract is in `internal/quantumevidence/preview.schema.json`. It does not select policy, rescan, contact a network, alter the report, or persist evidence.
- `whole_asset_approval` is always `NOT_GRANTED`; the original deterministic PQC RED/GRAY status is reported without change. Collector completeness is exposed separately from semantic completeness, which remains false/unmeasured. No source candidate count, empty scan or selected-policy PASS can create a positive readiness status.
- For TLS key establishment only, `OBSERVED_SCOPED` requires one complete, error-free TLS endpoint report with exactly one TLS 1.3 protocol observation and one matching, unsuppressed, HIGH-confidence `tls-handshake-v1` negotiated group. Algorithm, typed group/operation, exact semantic fact, detector, public-metadata provenance and endpoint must agree. The reviewed groups are `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; unknown or contradictory groups remain UNKNOWN. A known classical exchange remains a blocker even alongside a hybrid observation.
- The group allowlist is evaluator-owned and versioned, not tenant-selected. Adding, removing or changing a group requires a reviewed successor evaluator/schema and fixed-answer migration tests; old previews keep their v1 meaning and unknown groups never fall back to a guessed successor.
- Authentication is a separate obligation. An observed quantum-vulnerable TLS certificate is a known classical dependency; positive certificate/authentication requirements are not evaluated in this version. Repository ML-KEM/ML-DSA findings are counted only as source candidates, never runtime proof. The output copies no target path, source snippet, certificate, private material, arbitrary evidence text or full policy.
- Malformed/oversized reports, duplicate or unsafe finding IDs, incompatible historical schema, assessment tampering and cancellation close. Input-file checks reuse the bounded regular-file, same-inode and stable-file local policy loader. Fixed generic errors do not echo content or paths.

## Compatibility and trust

This is a new local preview contract, not a change to report schema 1.5, `evidence-assessment-v2`, policy-result 1.3, signed envelope 1.1, PostgreSQL or dashboard DTOs. Saved reports and accepted historical results are unchanged. A local report is not signature-verified by this command; its scoped observation is a review aid, not externally authoritative evidence. A future hosted result requires its own versioned signed field, tenant-bound acceptance-time recomputation and rollout gate before the dashboard may project it.

## Limits and references

One successful handshake proves only the selected exchange in that connection, not every client, endpoint, retry, certificate chain, trust store, application key use or data-at-rest dependency. Go's [crypto/tls documentation](https://pkg.go.dev/crypto/tls) names the supported hybrid groups. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) specifies ML-KEM as key encapsulation; [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) separately specifies ML-DSA digital signatures. This preview does not assert module validation, complete TLS conformance or regulatory compliance.
