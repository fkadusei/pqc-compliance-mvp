# ADR 0207: Versioned scanner capabilities and portable Python parsing

Date: 2026-09-22

Status: Accepted; implementation and validation recorded in VALIDATION.md.

## Context

PQC-052A requires claims about supported ecosystems to be traceable to actual code and tests. A filename allowlist, parser availability, a HIGH confidence label or passing a synthetic fixture does not establish comprehensive API coverage or measured accuracy. Source inspection also found Python's native adapter linked absolute Homebrew paths and was restricted to darwin/cgo, unlike the other module-backed native adapters. The user requires OS-agnostic Python parsing.

## Decision

Publish `internal/supportmatrix/matrix.json`, a versioned embedded capability reference with per-profile language/extensions, library/API scope, parser conditions, fallback, operations, parameters, source/test references, unqualified release-range disclosure and limitations. `pqcscan capabilities --format json` serves the machine-readable view; default Markdown matches `docs/SCANNER_SUPPORT_MATRIX.md`. Tests resolve referenced source and test symbols, detect repository-extension omissions, verify CryptoDB version and prevent generated-document drift. Data is compiled in and cannot configure scanners, grant network access or change posture. Runtime scan evidence remains authoritative for which detector actually ran.

Every initial quality entry is unmeasured. No precision/recall numbers or supported library release ranges are invented. Rust, Ruby, shell/config and generic text recognition are described separately from the eight semantic language targets. PQC identifier matching and dependency declarations retain their weaker meanings. Future UI/API capability views should consume this same catalog; those integrations are not implemented by this slice.

Replace Python's Darwin C wrapper with the official Go Tree-sitter binding and pinned Python grammar v0.25.0. Native selection is `cgo`, without OS-specific library paths. Use one bounded parse and iterative traversal, with source/node/call/span/time limits; filter comments/standalone strings while preserving offsets and aliases/multiline facts. Invalid or over-budget source falls back explicitly to the existing Python lexical detector. Non-cgo builds remain supported. Native cross-platform tests must assert the native detector rather than silently skip.

## Boundaries and limitations

The matrix is descriptive, not policy input. Native parsing still requires a compatible C toolchain; non-cgo releases retain different capability. Native Windows execution needs CI/platform evidence and is not implied by Windows non-cgo cross-compilation. No target execution, new scan authority, tenant selection or private-material access is added.

Existing fallback/coverage status semantics are not silently changed here. File traversal completeness is not semantic completeness; whether fallback or unsupported ecosystem evidence can incorrectly appear fully covered remains a PQC-052B/F investigation. Specific ground-truth targets include Go AES-constructor/GCM attribution, legacy Kyber/Dilithium conformance labeling, alias shadowing, dynamic calls and absent version validation. Declaring these limitations is not fixing them.

No comprehensive ecosystem qualification or measured quality is claimed. Next is PQC-052B's reviewed executable corpus and per-profile accuracy/parameter measurements, followed by targeted semantic fixes. Any public schema/policy change resulting from those findings requires its own reviewed compatibility decision.
