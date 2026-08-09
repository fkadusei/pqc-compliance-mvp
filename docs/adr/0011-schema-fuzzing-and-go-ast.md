# ADR 0011: Enforced report schema, fuzz targets, and Go AST

- Status: Accepted
- Date: 2026-08-09

Every JSON report is validated against an embedded Draft 2020-12 schema before disk write. The embedded schema is the runtime copy; a structural equality test prevents drift from the documented schema. Validation uses `github.com/google/jsonschema-go` v0.4.3 and requires Go 1.23.

Go source uses the standard parser/AST rather than Tree-sitter, avoiding another grammar dependency where the language toolchain already provides a maintained parser. Calls and aliases become semantic facts, comments are removed with offsets preserved, and parse failure uses the explicit pattern fallback.

Native fuzz targets cover arbitrary Python parser input and a SHA-256-derived private-key body canary. Fuzzing is defense-in-depth and does not prove that sensitive bytes never existed in lower-level I/O buffers; marker-first processing, bounded reads, deterministic canary tests, and future memory instrumentation remain necessary.
