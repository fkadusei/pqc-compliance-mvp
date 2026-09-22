# ADR 0208: Synthetic scanner quality baseline

Date: 2026-09-22. Status: Accepted; bounded PQC-052B1 implementation, broader B work remains open.

## Decision

Use an original, versioned embedded corpus with independently authored expectations rather than treating scanner output as truth. Expectations bind a support-matrix profile, synthetic source, filename, rationale, rule/line and selected typed parameters. A bounded tooling executable invokes the real repository engine at fixed time, without target execution or network access, and emits minimized per-case/per-profile metrics with explicit null denominators.

Keep the desired oracle separate from measured native/non-cgo regression checkpoints. Known false positives, false negatives and parameter failures remain visible and may be regression-stable without being acceptable quality. A changed checkpoint requires review of the oracle and scanner behavior; test success alone never establishes ecosystem qualification.

## Boundary

The command accepts no arbitrary source, target, credential or provider. Only embedded synthetic snippets enter temporary exclusive directories. Existing engine containment and private-material controls remain in effect. Output excludes source, absolute paths, raw evidence and raw errors. The collector/evaluator/result trust model and product posture are unchanged. This is development measurement tooling, not an ingestion service or replacement for production scan policy.

Report schema/corpus 1.0.0 uses one expected rule per source line per case and evaluates only explicitly listed parameter fields. Missing detections count against parameter checks. Cases avoid two legitimate same-rule operations on one line; broader location matching needs a deliberate schema change. Collection completeness remains the current engine measure and is not semantic completeness.

## Consequences

The first 31 synthetic cases expose reproducible Go rule/import attribution problems, Python direct-import and wrapper-parameter gaps and fallback-specific false positives. They guide PQC-052C without silently changing detection. Sample ratios cannot establish population accuracy. Generic text/manifest profiles are not exercised; certificate/TLS, library versions, representative public repositories and independently approved thresholds remain PQC-052B follow-up. Native Windows execution remains pending the CI work introduced with PQC-052A.
