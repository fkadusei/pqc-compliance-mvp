# ADR 0216: Bounded npm lockfile records

Date: 2026-09-22. Status: Accepted; PQC-052D1, not completion of D.

## Decision

Read the `packages` table in package-lock.json versions 2 and 3, following the [npm format specification](https://docs.npmjs.com/files/package-lock.json/). Project recognized crypto-library names, recorded semver and literal dev/optional/devOptional flags into CBOM records of type `crypto-library-lock-entry`. Keep the source lockfile path. Direct manifest records remain `crypto-library-dependency`; neither represents executed algorithm use, installed software or verified artifact origin.

Supported package locations use repeated `node_modules/<name>` segments, including scoped names. Metadata paths are never opened. Multiple versions remain separate; identical name/version/flags within one source file collapse. Do not infer direct/transitive relationships from hoisting depth or reconstruct a graph. Per-installation locations, cross-file reconciliation and workspace/alias resolution remain D2+.

Only exact case-sensitive npm field names supply projection values; unknown metadata cannot override them through Go JSON case folding. Ignore download URLs, integrity strings, scripts, license/owner claims and arbitrary attributes. No network, package installation, target execution or integrity verification occurs. Existing report-schema strings support the new component type; no wire/database migration or cryptographic-policy change is made. Matrix version 1.5.0 identifies this capability.

## Bounds and closed behavior

The shared manifest projection also rejects opaque URL/path/alias version references and unsafe name/scope shapes before emitting any recognized-library record. Non-registry references require a separately minimized source-reference contract; do not retain credentials or private paths in the version field. Raw format-parser errors no longer enter scan reports. Surrounding version/scope whitespace is normalized; historical reports are unchanged.

- At most 2 MiB per file, 10,000 package-table entries including root, 1,024 distinct crypto records, 200,000 visited JSON values/keys, depth 64, metadata path length 1024, package name length 214 and version length 128.
- Reject duplicate JSON keys, invalid UTF-8, malformed/trailing JSON, unknown lockfile versions, inconsistent explicit names, relevant null/type mismatches and unsupported recognized-library version forms.
- Reject links and workspace/alias layouts. No partial lock-entry list escapes a rejected file; existing failed-manifest/error coverage prevents unsupported input from producing GREEN.
- Standard private PEM markers are rejected before JSON projection. No private-key, JWK, artifact or credential parser is used; ignored metadata is never copied into results or parse errors.
- Check regular-file type before opening; retain existing root-containment, same-file and bounded-read checks. This is not qualification against every concurrent filesystem race or hostile filesystem provider.

These are per-file/parser limits, not enterprise repository-scale qualification. Registry authenticity, installed state and lock/manifest agreement are not assessed. The v2 legacy `dependencies` table is not the selected source; the packages-table profile is explicit.

## Validation and follow-up

Tests cover v2/v3, scoped/nested entries, multiple versions, output minimization, duplicates/type/null/version/name/path/depth/byte/package limits, cancellation, FIFO pre-open rejection, deterministic ordering and engine coverage closure. The lockfile-only result remains GRAY with no findings. Existing source findings remain source-derived.

D2 must add reviewed manifest/lock reconciliation, ambiguity handling and safe source/instance provenance. Workspace/alias/legacy formats and dependency graphs require explicit support, not silent fallback. Existing package.json duplicate-key handling and a safe representation for currently rejected non-registry references remain follow-up work. Broader ecosystem and production qualification remain open.
