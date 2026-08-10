# ADR 0004: Pattern bootstrap, Tree-sitter/AST destination

- Status: Accepted; Java/JavaScript/TypeScript portion implemented by ADR 0022 in v0.18
- Date: 2026-08-08

Simple versioned patterns provide executable fixtures and fast feedback, but cannot reliably distinguish comments, declarations, aliases, or actual use. Findings therefore start at MEDIUM confidence. Tree-sitter adapters will parse supported languages and feed normalized call/import facts to detectors. Regex/substrings remain a fallback for unsupported files and manifest-like formats, with provenance and confidence exposed.
