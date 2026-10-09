# ADR 0274: Fail closed on unsupported receiver compatibility

Date: 2026-10-08
Status: accepted C8 current-profile preflight; report-1.7 activation remains open

## Context

The API read comma-separated result, report and runner version lists from
deployment environment. Its construction checked only for nonempty lists
and a bounded clock skew. Unknown or duplicate versions could appear in a
running compatibility policy; a present but empty variable silently fell
back to its default, and empty CSV members disappeared. Current report-1.7
result and job gates still reject issuance and acceptance, but a permissive
configuration surface would make a future rollout ambiguous. C7 also showed
that runner version is not binary identity: both old and current sources
still report `0.100.0`.

## Decision

At API configuration load and at `controlplane.NewServer` construction,
validate one closed **current** compatibility policy. Result versions are
only `1.0.0` and `1.1.0`; report versions are only `1.4.0`, `1.5.0` and
the separately governed npm `1.6.0`; runner versions are one to eight
distinct stable numeric `major.minor.patch` strings. Lists reject empty,
duplicate, wildcard, unknown, overlong or oversized values. Clock skew
remains 0–5 minutes. Listing report 1.6 additionally requires policy-bound
result 1.1. A present empty environment value is an error, not a return to
defaults. Each raw compatibility list is bounded to 512 bytes before split.

Report **1.7.0 is deliberately absent**. Adding it to an environment
variable now fails API startup before a listener opens. The only current
1.6 opt-in remains an operator-chosen receiver list plus the existing
job-1.2, runner lease capability and registered policy compatibility.
No target, lease request or runner can amend these lists. Job 1.3 storage,
lease selection, worker execution, report signing and hosted acceptance
remain denied; this change does not create an activation switch.

Compatibility removal governs **new** admissions. A signed submission
already accepted under an exact immutable receipt may return the same
`DUPLICATE` receipt after a list rollback; changed content or a new
idempotency identity remains subject to current compatibility and is
rejected. The receiver rechecks the job/report pairing before this retry
path. Thus rollback does not rewrite history or reauthorize a new result.

The operator ritual for any later report-1.7 activation must be a separate
reviewed change: exact selected profile, worker/receiver artifact identity,
job/lease and policy capabilities, migration, downgrade/refusal, old-binary
drain, replay/rollback, independent approval and observability. A future
allow-list expansion alone can never authorize 1.7. Runner-version syntax
and compatibility do **not** attest a binary or authenticate mTLS; C7's
distinct-version release and worker-first drain remain mandatory.

## Consequences and testing

Synthetic tests reject report 1.7, unknown/duplicate/empty lists, wildcard
runner versions, overlong CSV and an npm list without result 1.1. Default
and reviewed npm opt-in policies remain valid. Construction and actual
environment loading reject the same bad states. A signed report-1.6 result
passes before rollback; after removing 1.6, exact retry returns the prior
receipt but a newly signed submission is incompatible. Existing report-1.7
and job-1.3 denials remain independent safety gates.

This is a configuration/contract hardening slice, not an operational
rollout or production qualification. Existing deployments using custom
non-numeric runner labels must migrate deliberately; no silent fallback is
provided. No schema, migration, algorithm, posture, suppression or
production-action decision changes here. C4B2B2B2 and C9–C12 remain open.

## Independent review disposition

A non-author reviewer froze **APPROVE** for exact PR #246 code head
`5759dff7183399a29a12b91cc9b5e10c59bdf638` on 2026-10-08, with
no required corrections. The restricted decision remains outside Git;
its SHA-256 is
`a6840a2b4081776bb73efc2056554afcf6dcf8a23ec78c82911b6889ad85e0a7`.
The reviewer statically traced both startup gates, closed version sets,
the current 1.6 job/lease/profile pairing, exact-receipt rollback behavior,
job-1.3/report-1.7 denials and unchanged C7 suppression boundary. They
executed no tests, server or database; local test records and CI remain
separate gates. The approval covers this current-profile preflight only,
not a future 1.7 activation ritual or production qualification.

The reviewer recorded informational notes: a future embedded server must
continue to call the constructor gate; runner allowlists require deliberate
operator maintenance; CSV whitespace is trimmed without changing exact
member admission; and the future 1.7 activation transition is not built.
None grants new authority. C7 distinct-version worker draining and
C4B2B2B2/C9–C12 remain required.
