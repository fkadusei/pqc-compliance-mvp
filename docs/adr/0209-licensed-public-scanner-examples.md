# ADR 0209: Licensed public scanner examples

Date: 2026-09-22. Status: Accepted; bounded PQC-052B2A, not completion of B2.

## Decision

Extend ADR 0208's fixed offline corpus with two unchanged Go 1.26.6 upstream MD5/SHA-1 example files, pinned to a resolved commit and accompanied by their full BSD-3-Clause license and provenance. Keep inputs as embedded `.txt` assets so the build never compiles or executes them. The runner still accepts no target and has no acquisition/network interface.

Corpus version 1.1.0 contains 31 synthetic cases and two public examples. Measurement report schema 1.1.0 adds a closed per-case `source_kind` (`original-synthetic` or `licensed-public-example`) and changes exercised profile status to `sample-only`; consumers must not interpret the earlier synthetic-only label as applying to public files. This is development measurement output, not a product finding, posture or signed-result schema migration.

Expected rule/line observations are authored before measurement; observed native/non-cgo checkpoints remain separate. Preserve old case outcomes and identify public examples individually so adding easy positive samples cannot conceal unchanged defects. No product detector, policy, authority, crypto algorithm or database changes are made.

## Limits and follow-up

Both examples have three expected hash uses, but they are only two upstream test files, not whole representative repositories. Exact version provenance is not a supported-version-range claim. Independent review, additional libraries/languages, manifests/certificates/TLS, generated/vendor/build variants, resource behavior and justified acceptance thresholds remain B2. Live customer evidence stays restricted. Existing B1 defects remain C work.
