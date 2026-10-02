# ADR 0237: Measure unresolved JCA factories in a pinned Java OTP repository

Date: 2026-10-01
Status: accepted for PQC-052B2G3 candidate evidence; independent review remains open

## Context

The quality suite now has unchanged whole Go and JavaScript samples. Java/JCA has only small synthetic positive and lookalike cases. A real library can use generic `Mac` and `KeyGenerator` factories through variables and wrappers without carrying a literal algorithm on the call line. Counting parsed files or searching for the word HMAC cannot establish semantic coverage.

Code review confirms two separate causes: `Mac` is an admitted JCA type, but the current HMAC rule expects HMAC-specific evidence that the variable-based factory calls do not supply; `KeyGenerator` is absent from the reviewed Java type/package inventory. Extending the HMAC rule to match every generic MAC factory would invent an algorithm family. C7A must add neutral unresolved inventory and exact framework attribution instead.

## Decision

- Admit all 21 unchanged tracked text files of the MIT-project `jchambers/java-otp` tag `java-otp-1.0.0`, resolved commit `e5e4553783d767daf59df1fea33719181be5bf4b`, under top-level `testdata/public_repositories/jchambers-java-otp-1.0.0/repo`. Retain the full project copyright/license and per-file headers; the Maven wrappers also have Apache 2.0 headers, so supplemental Apache license/attribution records live outside the unchanged upstream subtree. Keep adjacent provenance and a bounded test-only canonical path/content identity, with fixture-scoped byte/line-ending preservation. Public RFC OTP vectors are non-deployable conformance examples; no private-key body, key container or deployed credential is admitted.
- Treat the upstream Maven wrappers, publishing workflow, configuration and benchmark as read-only data. They never become build/dependency/plugin/credential/network authority. Tests use the existing real repository engine and never execute, compile, install or fetch the target.
- Before scanning, author six desired unresolved JCA factory/probe sites in a separate strict test-only JSON oracle: four `Mac.getInstance` sites and two `KeyGenerator.getInstance` sites. Keep library, example, test-availability and benchmark roles distinct. Generic MAC is not presumed to be HMAC. Record one explicit 512-bit `init` argument separately from the example's unresolved computed size; neither is proof of generated-key properties.
- Pin observed native/non-cgo outputs separately from desired source observations. Both modes currently emit zero normalized findings and zero known crypto-library declarations, leaving all six factory observations unrepresented. This is a semantic inventory gap, not six approved HMAC false-negative labels or an accepted accuracy rate. The test fails on an unreviewed output change while retaining the desired denominator.
- Preserve incomplete coverage: 21 discovered, 14 scanned, four skipped (three intentionally ignored), one analyzed Maven manifest and three unsupported files/extensions (`.cmd`, `.html`, `[none]`). All posture dimensions remain GRAY. Documentation-only snippets in `overview.html`, wrapper consumers, `doFinal`/`generateKey`, algorithm constants, availability probes and build selection retain explicit review questions.
- Support matrix 1.11.0 records the Java gap and test reference while retaining bounded/unmeasured qualification. The 39-case desired corpus, its report schema, CryptoDB, deterministic policy, product detector behavior, source version and authenticated authority remain unchanged. Synthetic observed checkpoints change only their matrix version.

## Follow-up

`PQC-052C7A` must inventory exact JCA MAC and symmetric-key factory calls with unresolved algorithm/parameters, import/type/conflict closure and minimized facts. `PQC-052C7B` then addresses selected local configuration/constant/wrapper tracing, separating a configured key size from digest length and runtime proof. `PQC-052B2G2B` non-author source-role/purpose adjudication and representative per-cell thresholds remain separate. This one small library does not qualify Java RSA/ECC, providers, active builds or enterprise workloads.
