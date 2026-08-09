# ADR 0001: Go for the scanner

- Status: Accepted
- Date: 2026-08-08

Go provides portable binaries, good filesystem/TLS libraries, explicit concurrency, and a small operational footprint. The scanner originally targeted Go 1.22; v0.7 raises the minimum to Go 1.23 for the enforced JSON Schema validator. Language analysis libraries may be linked behind adapters. Trade-off: some AST ecosystems are stronger outside Go, so plugin boundaries must not expose parser-specific types.
