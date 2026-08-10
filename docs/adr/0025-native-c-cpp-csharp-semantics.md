# ADR 0025: Native C, C++, and C# cryptographic semantics

**Status:** Accepted
**Date:** 2026-08-09

## Context

The lexical C-family adapter removes comments and extracts balanced calls, but cannot distinguish declarations, unrelated calls, descriptive strings, or type-bound .NET operations reliably. OpenSSL also commonly passes a named constant cipher list into an `SSL_CTX` call, while C# commonly stores a factory result in a local before signing or deriving a key. Treating every crypto-looking string as active code inflated findings; ignoring all local values lost real operations.

## Decision

Pin the official Tree-sitter C 0.23.4, C++ 0.23.4, and C# 0.23.5 Go grammar modules. Use the existing complete-tree requirement, iterative walk, size-scaled 250 ms–3 s timeout, 200,000-node ceiling, 1,024-call ceiling, and 16 KiB fact ceiling. Invalid syntax, exceeded budgets, parser unavailability, and `CGO_ENABLED=0` use the existing MEDIUM-confidence lexical adapter.

Emit HIGH-confidence facts only for reviewed C/C++ OpenSSL EVP/SSL/TLS, RSA, EC/ECDSA/ECDH, AES, OQS, and named PQC call families, and reviewed C# RSA, ECDSA/ECDH, AES-GCM, and named PQC types. Canonicalize C# `using` aliases, typed locals, and direct crypto factory/constructor locals. Propagate a C/C++ `const char*` only when its complete concatenated value is bounded and every cipher/group token passes a strict algorithm allowlist. Redact every other string argument before facts enter findings. Private-key content remains prohibited independently of the parser.

## Consequences

Comments, declarations, standalone migration strings, unrelated lookalikes, and unvalidated constants no longer become native findings. Actual signing, verification, encryption, key agreement, EVP, and SSL/TLS configuration calls retain detector provenance and HIGH confidence. CryptoDB 1.3.0 adds reviewed OpenSSL provider/cipher and .NET operation patterns.

This is local semantic analysis, not whole-program data flow. Function pointers, reflection, macros or wrappers that hide calls, complex reassignment, and dynamically constructed algorithm names can be missed. Multiple same-rule calls starting on one line still share the current line-level identity.

## Alternatives considered

- **Keep lexical-only C-family scanning:** portable but preserves known false positives and misses receiver-bound operations.
- **Run Clang or Roslyn inside the scanner:** richer semantics but adds heavyweight toolchains, target build assumptions, and a larger untrusted-code boundary.
- **Propagate every string local:** improves recall but violates evidence minimization and can leak arbitrary application data.
