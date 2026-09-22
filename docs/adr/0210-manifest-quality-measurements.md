# ADR 0210: Separate manifest quality measurements

Date: 2026-09-22. Status: Accepted for tooling; draft metadata expectations await independent review. Slice: PQC-052B2B.

## Decision

Add six authored manifest cases to the offline measurement corpus: Python requirements, npm runtime/development declarations, Go modules, Maven, and two comment/lookalike negatives. Measure dependency records separately from active findings. No package installation, dependency resolution, target execution or network call is allowed.

Corpus/report 1.2.0 adds optional `declarations` metrics per measured case/profile. Exact matching requires name, declared version text, ecosystem, scope, fixture path, dependency type and absence of inferred algorithm uses. Each observation matches at most once. A mismatch is one unmatched record and one missing expected record; it does not necessarily mean the library was missed. Empty denominators remain null. The report exposes counts only, not raw component metadata or paths. Product finding/CBOM/signed-result schemas do not change.

The manifest profile requires an explicit declaration oracle (including empty negatives) and no expected active findings. Existing finding metrics independently expose any spurious source detections. Scorer tests cover duplicate/missing/wrong-field/wrong-path/algorithm-bearing observations and aggregation.

## Observed limits

All five dependency names are present, but three records exactly match the draft metadata oracle. Python retains `==45.0.0` rather than the draft `45.0.0`; Maven maps absent scope to `runtime` rather than the draft `compile`. These are representation/normalization questions for independent review, not two proven missed libraries. Preserve both observed and desired records until the canonical semantics are agreed; never silently update expectations to get a pass.

All six manifest-only cases retain incomplete source coverage because the engine requires analyzed source files for complete coverage. Zero collector errors is not equivalent to complete source evidence or GREEN. Existing 33 case outcomes remain unchanged. Independent review, broad repositories, certificates/TLS, resource behavior and approved thresholds remain B2 work. No detector or production policy fix is made.
