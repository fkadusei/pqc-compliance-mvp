# ADR 0232: Repository cancellation closes before opaque metadata admission

Date: 2026-10-01
Status: accepted; bounded PQC-052B2F implementation and local tests

## Context

The repository scanner already capped source files at 2 MiB and aggregate scanned bytes at 50 MiB, but it checked cancellation after the opaque key-container marker branch. A pre-cancelled direct scan could still count and emit a marker from a `.p12` file. `scanFile` also did not check cancellation during line processing. The engine rejects a cancelled scan before publishing a report, but collector work should stop promptly and not return an apparently complete direct-scanner result.

## Decision

- Check context before root resolution, each `WalkDir` entry, immediately before opaque marker admission, after the walk and before/during/after a source read. Cancellation appends one classified error, increments failed-file coverage and clears earlier direct-scanner findings/components, including a marker admitted just before the final check; a source-read cancellation discards partial findings for that file. The engine continues to return no report for cancelled work. No target content, path details beyond the existing scanner error contract, key body or credential enters cancellation output.
- Retain existing 2-MiB per-file and 50-MiB aggregate limits. Exercise them through the real engine with synthetic sparse files. Opaque `.p12` inputs are never opened; only extension-based markers are emitted until the aggregate cap, and overflow lowers coverage and blocks GREEN.
- Add two original, bounded multi-file quality fixtures: Go build-tagged/generated source with explicit vendor/output exclusions, and compact versus expanded Node crypto. Desired oracles remain separate from native/non-cgo observed checkpoints. All build-tagged files are **inventory candidates**, not evidence of a selected or executed build.
- Prepare an unapproved independent-oracle review packet pointing to existing source, public-source license/provenance, expected/observed checkpoints and a blank reviewer decision record. This packet is not an approval or a substitute for representative enterprise samples.

No policy algorithm, CryptoDB rule, finding/report schema, tenant authority, network access, new dependency or cryptographic profile changes. Cancellation behavior is a scanner trust-boundary change; historical reports remain immutable and a re-scan can report different incomplete coverage if cancelled. The JSON quality corpus remains 39 cases; the separately scored multi-file set grows from five to seven.

## Limits

The resource test uses sparse synthetic files and measures enforcement, not enterprise throughput, CPU, peak RSS, huge directory fan-out, filesystem races or customer-scale acceptance. The current source matcher has one rule/site/line quality unit and cannot score multiple same-rule operations on one minified line without a schema revision. Build-tag conditions, generated-code provenance and excluded directories do not establish runtime liveness or semantic completeness. Independent oracle review, approved representative repositories and per-profile thresholds remain open under PQC-052B2.
