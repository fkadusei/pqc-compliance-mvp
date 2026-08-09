# ADR 0013: Stage Java and JavaScript semantics before native grammars

## Status

Accepted as an interim implementation

## Context

The MVP needs context-aware JCA and Node cryptography inventory, but the local and CI environments currently provide only the Python Tree-sitter grammar. Treating raw Java and JavaScript as plain text creates obvious comment false positives and misses multiline calls and aliases.

## Decision

Add a portable lexical-semantic adapter for Java, JavaScript, and TypeScript. It removes comments without changing line offsets, preserves strings, extracts bounded balanced calls, and canonicalizes a small reviewed alias set. Findings use MEDIUM confidence and detector-specific provenance. Malformed strings or block comments fall back to the existing pattern detector.

This adapter does not satisfy the native Tree-sitter backlog item. Native grammars will replace its parsing layer while retaining the analyzer contract and fixtures.

## Consequences

The scanner gains useful cross-platform semantic inventory immediately without new runtime dependencies. It still cannot reliably distinguish every declaration, shadowed identifier, template interpolation, or language-specific construct, so policy and reports must preserve MEDIUM confidence.
