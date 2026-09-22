# ADR 0215: Bounded Python local-wrapper tracing

Date: 2026-09-22. Status: Accepted; PQC-052C2B.

## Supported boundary

The qualified-module form is specifically `from cryptography.hazmat.primitives.asymmetric import rsa` with an optional alias. C2A's admitted direct-function imports are also supported. Other import forms remain outside this trace implementation rather than being guessed.

Comments and one leading plain literal docstring are harmless and may accompany the sole return. Evaluated strings (including f-strings), additional executable statements and annotations are not admitted as a simple wrapper.

The portable native parser may trace one integer literal through one same-file plain module-level function. The function has one unannotated/default-free parameter and exactly one return statement calling RSA `generate_private_key`, with a `key_size` parameter reference and optional literal public exponent. Exact imported RSA modules (including aliases) or admitted C2A direct-function imports bind the primitive. One direct top-level caller must appear after the definition and supply one positional or matching keyword integer in the supported 100–65536 range.

No competing caller, function alias/rebinding, parameter mutation, decorator, async function, annotation, default, branch, loop, nested caller, recursive call, argument splat, dynamic expression, cross-file input or wildcard/dynamic namespace may establish this trace. File-wide module-binding uncertainty closes propagation. Caps are 32 candidate wrapper shapes and 64 module import entries, in addition to existing source, syntax-node, call-count and call-span budgets. Reference tracking retains only enough uses to reject ambiguity. No Python code, package manager or target dependency executes.

## Evidence and assessment

Qualified RSA call arguments are normalized through the reviewed literal-keyword extractor. Ineligible wrapper parameters remain UNKNOWN; unrelated expressions/public exponents cannot supply numeric strength. Native v3 evidence is the canonical call view used for assessment rather than an exact raw-line quotation; original file/line remains the source reference. Non-call assignments to the imported generation attribute no longer masquerade as an additional invocation.

Successful traces add fixed `parameter-provenance=single-local-wrapper-literal-v1` and a bounded `wrapper-call-line` fact at the primitive site. This establishes only the observed local call's size, not every possible call to an exported wrapper. Classical profile 1.4.0 keeps adequate traced sizes GRAY/REVIEW_REQUIRED; a known weak traced size remains RED. PQC RSA risk remains RED. Metadata-only exports retain the normalized parameter and conservative assessment; no universal function-parameter claim is implied.

Label native Python v3 and support matrix 1.4.0. CryptoDB 1.6.0, corpus 1.3.0 and product schemas are unchanged. Historical reports/job/profile pins are not rewritten. The desired local-wrapper oracle was not changed; it now passes. Cross-file and non-cgo limitations remain.

## Completion and follow-up

This completes the defined local one-hop capability, not whole-program analysis or production qualification. Negative tests must retain uncertainty instead of raising limits or guessing values. Wider control flow, parameter assignments, positional primitive arguments, cross-module analysis, approved enterprise corpus and independent review remain tracked under PQC-052. Next is a reviewed delivery/CI checkpoint and end-to-end scanner acceptance demonstration.
