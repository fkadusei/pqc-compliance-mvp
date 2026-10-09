# ADR 0277: Admit signed-result parsing to the bounded fuzz campaign

Date: 2026-10-08
Status: proposed C11 campaign expansion; live full-run qualification pending

## Context

ADR 0275 closed duplicate-key ambiguity in current signed-result parsing and
added `FuzzSignedResultJSON`, but the target was not in the weekly/manual CI
campaign or local `make fuzz`. A PR's skipped fuzz job is not a pass. The
existing 15-target campaign requests nine minutes of fuzz time under a
20-minute job cap; setup, compilation and corpus startup also consume time.
The previous ten-minute cap cancelled a final target even though earlier
steps had passed. C11 must preserve an observable whole-job result.

## Decision

Add `FuzzSignedResultJSON` to the schedule/manual-only CI fuzz job for
30 seconds and to local `make fuzz` for ten seconds. Use at most two fuzz
workers for this signature-heavy target. The 16 CI targets now request
570 seconds (nine minutes 30 seconds) under the unchanged 1,200-second
job cap, leaving 630 seconds for setup, compilation, corpus startup and
overhead. The repository budget test pins all 16 ordered package/target/
duration commands, rejects `continue-on-error` and step-level `if` skips,
requires exactly the 20-minute cap and at least five minutes of headroom,
and checks the local
target. A changed command, skipped target or masked failure requires review.

Strengthen the fuzz harness to reject parse errors that reflect its
private-material canary across direct, hybrid and legacy inputs. Accepted
fuzz inputs still require strict JSON and a typed round trip. To bound
mutation cost, the harness skips inputs larger than 256 KiB; this is not
the transport limit. Separate parser tests exercise the actual 16-MiB
byte ceiling, depth-80 ceiling and the exact 1,000,000/1,000,001-token
boundary before schema or typed decoding.

## Completion and limits

Local fuzz and unit tests are development evidence. After review and merge,
dispatch the complete CI workflow on that exact merged-main commit. Count
C11's campaign only if the fuzz job itself completes SUCCESS with all 16
target steps successful **and** the whole workflow succeeds. A skipped PR
fuzz job, timeout, cancellation, partial run or successful earlier targets
do not count. Retain the workflow run ID, commit, target conclusions and
elapsed time in `docs/VALIDATION.md`; do not publish raw fuzz corpora or
private material.

No parser production behavior, result schema, cryptographic profile,
job/lease issuer, signer, hosted report-1.7 acceptance, policy, posture or
production-action authority changes. Fuzzing is bounded and cannot prove
the absence of vulnerabilities, whole-language accuracy or production
qualification. C12's deterministic action contract and guarded activation
remain separate gates.
