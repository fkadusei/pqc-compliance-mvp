# ADR 0262: Give scheduled fuzzing a measured completion budget

Date: 2026-10-07
Status: accepted for local and GitHub CI validation

## Context

The `CI` workflow already runs a fuzz job on Monday schedules and manual
`workflow_dispatch` events, but not on ordinary pull requests. Its thirteen
targets request eight minutes of fuzz time in total. The job's ten-minute
wall-clock limit also includes checkout, Go setup, package compilation,
corpus loading and per-target startup. The 2026-10-05 scheduled run
`37303023173` was cancelled at that limit while the last Active Directory
identifier target was running; twelve targets had succeeded. Earlier weekly
runs were also cancelled. A cancelled campaign is not a successful fuzz gate.

ADR 0261 introduced an opt-in local source-role JSON companion. Its public
validator had strict schema and count checks but no byte limit or duplicate
JSON-key rejection, so ambiguous or needlessly large local input could reach
schema resolution. The companion remains outside signed/hosted results, but
its parser should still fail closed.

## Decision

Retain the weekly/manual-only `CI/fuzz` job and raise its wall-clock limit to
20 minutes. Add a 30-second `FuzzLocalSourceRolesJSON` target to that job and
a 10-second version to local `make fuzz`. The campaign now requests eight
and a half minutes of fuzz time, leaving bounded headroom for setup and
compilation. A repository test checks the scheduled/manual guard, exact target
set and at least five minutes of headroom, so later target additions cannot
silently recreate this timeout. Required pull-request checks and the rule
that skipped/cancelled fuzz is not a pass remain unchanged. A manual dispatch
runs the **whole** CI workflow, not just fuzz; a run is successful only if the
complete job succeeds.

`ValidateLocalSourceRolesJSON` now rejects inputs over 256 KiB, invalid
UTF-8, duplicate object keys, excessive nesting and excessive token counts
before schema/typed decoding. Its existing closed schema, role/basis pairing,
safe paths, count conservation and `0600` writer still apply. The 512-entry
maximum legitimate companion is tested against this byte limit. Fuzzing
checks bounded acceptance and typed round-trip consistency; a bounded run
cannot prove absence of all parser defects.

## Consequences and next gates

No scanner detection, signed report field, policy decision, posture,
persistence, tenant authority or deployment profile changes. A fresh manual
workflow run on merged `main` must demonstrate that the new target and the
entire fuzz job finish successfully; a PR's normally skipped fuzz job is not
that evidence. Keep the weekly schedule, inspect any future timeout against
actual target durations, and avoid silently extending costs or weakening
the target set. The separately versioned signed source/build-context and
production-action contract from ADR 0261 remains the next product slice.

## Verification addendum, 2026-10-07

After PR #229 merged, manual workflow run `37633768760` on exact main commit
`b537e38ceb9201602c17845bfc398da15c50ca2c` completed successfully. The
fuzz job finished all fourteen targets, including the source-role JSON target
and previously cancelled final Active Directory identifier target, in 10
minutes 42 seconds under the 20-minute cap. The other CI jobs also passed.
This verifies one bounded campaign and the time-budget repair; future
scheduled runs and production qualification remain separate evidence.
