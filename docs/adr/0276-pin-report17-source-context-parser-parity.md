# ADR 0276: Pin receive-first source-context parity across parser builds

Date: 2026-10-08
Status: C10 parity checkpoint independently approved; required PR CI remains separate

## Context

Report 1.7 source context is a receive-first contract. The current CLI emits
report 1.5 (or governed npm 1.6), with only a private opt-in source-role
companion. Earlier pinned restic tests showed equal native and non-cgo
findings, but CI did not run the CLI/source-context/report tests under both
parser builds. Matching counts alone could conceal changed finding IDs,
coverage names, unsafe disclosure or a mode-specific admission difference.

## Decision

Add `make test-report17-parity` and run it in required PR CI. It executes
the CLI, pinned scanner-quality, source-context, report and signed-result
test packages once with native parsing and once with `CGO_ENABLED=0`. The
public, byte-pinned restic v0.19.0 sparse selection is the positive
checkpoint: 36 current findings, 18 exact Go test-source IDs, a frozen
digest over those sorted IDs, and four safe skipped/ignored identities.
The test-only digest convention is: sort the 18 lowercase 16-hex IDs by
byte order, append one LF byte after every ID (including the last), hash
that byte stream with SHA-256, and lowercase-hex encode the result. This
convention is for reproducible test comparison only, not product signing,
finding authority or cryptographic posture.
The CLI test compares each receive-first 1.7 candidate entry to those
exact local IDs and verifies that its source-context object carries no
target path, selected-build claim or purpose claim. Both modes also run
the existing negative tests for forged context, malformed JSON, old-version
and hosted-1.7 denial, suppression separation, disclosure, receipt replay
and signed-result admission.

This is a regression checkpoint of observed behavior, not an independently
authored direct-crypto oracle. Its digest is not a cryptographic posture
decision or product signature. No target code is executed, dependencies are
not installed in the target, and no private reviewer record or local report
is published.

## Boundaries and next gates

No detector, CryptoDB, schema, producer, job/lease issuer, signer, hosted
acceptance, policy, posture or production-action authority changes. Report
1.7 and job 1.3 remain non-issuing. The pinned public selection and synthetic
negative tests cannot establish Go-wide accuracy, native Windows runtime
parity, deployed build selection, purpose, complete source coverage or
production qualification. Future C11 resource/fuzz upkeep, C12 action
contract and guarded C4B2B2B2 activation remain separate reviews.

An independent reviewer froze APPROVE for exact PR #248 head
`342e8810d1cc6bff43600afe8ecdb5c92433045d` (decision SHA-256
`583eda3e94ac5d7b683567c8a81df48548b5d6fe86741d14b26f3bdb609c7b88`).
The restricted decision remains outside Git. Review was static: no tests,
builds or scanner runs were executed by the reviewer. It checked the
`c8ae926..342e881` C10 delta; `c8ae926` is the actual PR base despite
an older ancestor being called “base” elsewhere in the frozen record.
Five notes are informational; the ID-digest convention above closes the
documentation note without changing the reviewed test. Fresh required PR
CI and mergeability remain separate delivery gates.
