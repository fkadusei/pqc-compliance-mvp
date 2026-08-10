# ADR 0022: Native Java, JavaScript, and TypeScript semantic adapters

- Status: Accepted
- Date: 2026-08-09

## Decision

Use pinned official Tree-sitter Go bindings and grammars for Java, JavaScript/JSX, and TypeScript/TSX when cgo is enabled. Require a complete error-free syntax tree, enforce a size-scaled 250 ms–3 s parse deadline, walk iteratively under explicit node/call/fact limits, and emit HIGH-confidence facts only for crypto-relevant call nodes. Retain the existing portable lexical-semantic adapters for non-cgo builds, invalid syntax, timeouts, and exceeded native budgets.

Canonicalize Java static imports and typed JCA/JCE receivers plus ES-module/CommonJS aliases for Node `crypto`, `jsonwebtoken`, and `jose`. Remove comments, descriptive strings, imports, declarations, and unrelated calls from native rule evaluation. Preserve algorithm-like literals needed by deterministic CryptoDB rules, but replace other string arguments with `<redacted>` before semantic facts enter findings.

## Consequences

Valid supported source produces fewer duplicate and non-executable observations, native detector provenance, and HIGH confidence without putting generative AI in the decision path. JSX and TSX become supported source extensions. The build gains pinned cgo grammar dependencies, while `CGO_ENABLED=0` remains portable with explicit MEDIUM-confidence fallback.

Tree construction does not provide full data flow. Dynamically constructed algorithm names, reflective calls, unrecognized library aliases, and values passed through complex variables can remain undetected. Multiple same-rule calls beginning on one line share the current line-level finding identity. C/C++ and C# still require native semantic adapters, and structured redaction must later be extended to all fallback detectors.
