# ADR 0214: Bounded Python direct function imports

Date: 2026-09-22. Status: Accepted; PQC-052C2A, wrapper propagation remains C2B.

## Decision

Extend the portable native Python Tree-sitter adapter to recognize module-level direct imports of `generate_private_key` from exact cryptography RSA/EC modules, with or without aliases. Import binding must precede the call. File-wide conservative checks reject reassignment, shadowing, duplicate/replacement imports, wildcard imports and known dynamic namespace operations; nested/conditional imports are not admitted. At most 64 candidate imports are expanded, within existing source/node/call/span budgets. This is static attribution, not installed-library identity or a guarantee against runtime patching.

New direct-call RSA/ECC facts use the existing rule-filter seam so unrelated source text cannot supply their parameters. Only literal integer `key_size` keywords in the supported 100–65536 range are retained, with hexadecimal/underscore normalization. Other expressions, strings, positional arguments, public-exponent values and curves remain UNKNOWN. Multiple calls starting on one line make parameter extraction conservative, because current finding locations lack call-column identity. Unknown key sizes remain classical GRAY; RSA quantum risk remains RED.

Label the native analyzer `python-tree-sitter-v2` and matrix 1.3.0. The non-cgo/invalid-source lexical fallback is unchanged and still lacks direct-function alias resolution. Existing module-alias behavior is not upgraded by this slice.

## Parameter safety correction

Regression testing exposed an existing heuristic that could interpret Python's public exponent as an RSA key size when `key_size` was unresolved. The classical extractor now rejects first-number positional inference for `RSA.GENERATE_PRIVATE_KEY`; explicit size evidence remains usable. A separate EC integration test exposed the generic `ECC/ECDSA/ECDH/X25519` family label being treated as observed X25519. Normalization now treats that label as generic ECC; actual source/public curve evidence remains usable. Version the classical profile as `SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.3.0`. New direct-import facts additionally suppress nested/string/same-line numeric contamination. Broader typed normalization for existing qualified-call paths remains C2B work; this is not a general dataflow solution.

CryptoDB 1.6.0, corpus 1.3.0 and product schemas remain unchanged. New scans can add previously missed RSA/ECC findings or downgrade unjustified classical assurance to review. Historical reports and governed compatibility pins are not rewritten.

## Evidence and limits

The unchanged six-case Python sample now has five native detections with zero misses and five of six parameter checks correct. Non-cgo remains four detections, one miss and three of six parameters correct. Wrapper propagation is still missing. Native alias/negative/budget tests and engine tests cover literal/hex/unknown/nested/string/multiple-call arguments. New native Windows/Linux execution requires fresh CI evidence; prior parser portability evidence is not qualification of this change. Independent review and enterprise ecosystem qualification remain open.
