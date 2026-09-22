# ADR 0212: Import-bound Go RSA/DSA attribution

Date: 2026-09-22. Status: Accepted; PQC-052C1A. AES mode attribution remains C1B.

## Decision

For successfully parsed Go, admit RSA GenerateKey and DSA GenerateKey/GenerateParameters findings only from direct selector calls bound to exact `crypto/rsa` or `crypto/dsa` imports, including aliases. Local/parameter shadowing and duplicate import aliases close this admission. ECDSA spelling alone cannot satisfy DSA. Other rule families retain existing behavior.

An optional detector rule-filter contract supplies only the admitted call facts to matching, evidence and downstream parameter extraction. Canonicalize the callee through a copied AST node rather than replacing arbitrary substrings in the admitted fact. Unrelated same-line calls cannot supply RSA key-size evidence. Default import names use the path basename while random-source facts retain the full crypto/math package identity.

Label the updated analyzer `go-ast-v2` and support matrix 1.1.0. CryptoDB 1.5.0 and product schemas remain unchanged: no new algorithm policy or authority is introduced. Re-scans can remove false findings and consequently change deterministic posture; historical reports are not rewritten. Reduced false positives do not establish complete coverage or a compliant repository.

## Limits

This is bounded syntax/import attribution, not compiler type checking, package loading, whole-program analysis, build-tag selection, dot-import resolution or multiple same-rule same-line location support. Malformed Go retains explicitly labelled lexical fallback, including its remaining false-positive risks. Other rule families and general call facts are not upgraded by this filter.

The Go measurement sample now has nine true positives and one false positive in both build modes, down from three false positives. The remaining AES constructor/GCM error needs C1B: preserve generic/unknown-mode evidence rather than hide it or manufacture a mode. Broader corpus and independent qualification remain open.
