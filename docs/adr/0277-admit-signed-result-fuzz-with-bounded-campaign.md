# ADR 0277: Admit signed-result parsing to the bounded fuzz campaign

Date: 2026-10-08
Status: C11 bounded campaign locally qualified on merged main; production qualification not claimed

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
workers to bound concurrent ML-DSA-65 signing work and memory pressure in
this signature-heavy target. The 16 CI targets now request
570 seconds (nine minutes 30 seconds) under the unchanged 1,200-second
job cap, leaving 630 seconds for setup, compilation, corpus startup and
overhead. The repository budget test pins all 16 ordered package/target/
duration commands, rejects `continue-on-error` and step-level `if` skips,
requires exactly the 20-minute cap and at least five minutes of headroom,
and checks the local target. A changed command, skipped target or masked
failure requires review.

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

## Non-author review disposition

A continuing non-author reviewer froze APPROVE for exact PR #249 code head
`c3de66e64a1aab14bb3d662354e7c2d96ee69023` in an original static
decision (SHA-256
`e154fc4709544d8e03319548ca7b57c06c45254bd6f54927cf0d1be8d77cbfa3`).
A separate frozen clarification addendum (SHA-256
`c33143930db452e83d707dd58e0166a5a143ec027b6a59a66ef0d7d4d422f021`)
confirms the reviewer authored no C11 material and had no pre-review
author-answer access. The same reviewer assessed earlier C1–C10 work;
there is no second human reviewer. This is a scoped non-author static
review, not a blind second-person review or test execution. Both restricted
files remain outside Git. The verdict has no required corrections. At review
time, the post-merge full-campaign condition above was still open; required
PR CI and the manual/scheduled campaign remained separate gates. The
subsequent outcomes are recorded below.

## Merged-main campaign evidence, 2026-10-09

After PR #249 merged, manual CI workflow
[run 37886072897](https://github.com/fkadusei/pqc-compliance-mvp/actions/runs/37886072897)
ran on exact merged-main commit
`3cfb107930809b5bb5be500ae573a5c298e4d6a9` and completed SUCCESS.
The fuzz job completed SUCCESS in 12 minutes 37 seconds under its 20-minute
cap; all 16 ordered target steps completed SUCCESS, including
`FuzzSignedResultJSON` (34 seconds) and the final Active Directory target
(30 seconds). The full workflow, including required test, browser and
three native Python parser jobs, completed SUCCESS in 13 minutes 30 seconds.
Exact per-target conclusions and elapsed times are retained in
`docs/VALIDATION.md`. This is one bounded campaign, not exhaustive fuzzing,
live report-1.7 issuance, a production-action decision or production
qualification.
