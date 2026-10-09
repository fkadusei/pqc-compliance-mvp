# ADR 0278: Separate non-issuing action review from cryptographic posture

Date: 2026-10-09
Status: C12A receive-first review contract approved by non-author static review; final PR CI passed and #251 merged

## Context

The scanner must retain true cryptographic findings even when a source file
appears to be a test or debug file. The independently reviewed restic
selection has seven classical-RED MD5 findings, three in `*_test.go`.
Report-1.7 source context can label a Go AST test-file location but cannot
prove the selected deployed build, runtime use or cryptographic purpose.
Letting that filename directly remove a production action would turn
target-controlled source text into policy authority. Current hosted result
paths still reject report 1.7 and job 1.3.

## Decision

Define a separate `internal/actionproposal` schema 1.0.0, with scope
`NON_ISSUING_REVIEW` and authority `NONE`. It accepts only a complete,
standalone, validated report 1.7 under the hosted evaluator's 8-MiB report
ceiling. Its `report_digest` is the registered immutable-content SHA3-384
identity of canonical `json.Marshal` report bytes, including all source
context; it is a content binding, not a signature. The parser rejects
duplicate/escaped-equivalent keys, invalid UTF-8, multiple JSON values,
unknown fields, more than 64 KiB, excessive depth/tokens, changed counts,
changed digest, reordered IDs and substituted source context before any
claim can be consumed.
Known PEM private-key header markers are rejected before schema resolution
or digest computation. This is a marker guard, not a claim that arbitrary
free text can be proven secret-free; report producers must already enforce
the platform's no-private-key-body boundary.

Every finding with a validated built-in RED assessment remains a
`REVIEW_REQUIRED` candidate, even when `suppressed` or located in a Go
test/debug file. Entries carry only canonical finding IDs and a fixed
`BUILTIN_ASSESSMENT_RED` basis. They are sorted by ID, capped at 512 with
a conservative withheld count; zero candidates is **not** an assertion
that the application is safe. There is no `NOT_REQUIRED`, exemption,
selected-build, purpose, action count, remediation command or posture field.
The proposal is recomputed from the entire report on validation and cannot
modify that report. The existing immutable-content digest owner remains the
only direct primitive importer; this package is an indirect consumer of its
closed default profile and adds no algorithm selection or fallback.

The package has no CLI, worker, API, policy, storage or dashboard caller.
A repository governance test fails if a product package starts importing
it without a reviewed activation. The existing native/non-cgo parity gate
now exercises the package and the pinned restic selection in both builds.

## Boundaries and next gates

This is a non-issuing review contract, not an operative production-action
decision. The restic checkpoint still yields 36 findings and **all seven**
classical-RED review candidates, including the three test-file MD5 calls;
PQC readiness remains GRAY and no RED/action count is discounted.
No report schema, cryptographic posture, signed result, job/lease issuer,
tenant authority, database, network authority or remediation execution
changes. A future C12B must bring separately authenticated and independently
reviewed selected-build and purpose evidence, organization policy authority,
signed/receipt binding, replay and rollback controls, and a distinct
operator-approved action decision. It cannot infer an exemption from a
filename, debug tag, scanner observation or absent coverage. C4B2B2B2
and C8 hosted report-1.7 activation remain separate gates. Local fuzz and
tests do not establish production qualification or whole-language accuracy.

## Non-author review disposition

A continuing non-author reviewer froze APPROVE for exact PR #251 code head
`299577578ef84ea7da9ad365d3d516f468291531` (original decision SHA-256
`6c539ed786cb6342ba5c9536461f2225d028a779d3b995d608ce52cfa2c0353f`).
A separate frozen correction addendum (SHA-256
`4248d98c499629b36e8daac0ca083f249dce0ed3f3c90658e9f2943599a6c096`)
clarifies the fixed `authority` field, the Azure/GCS/Swift MD5 ledger and
the actual base `e199ae7…`. Both restricted files remain outside Git and
the original is untouched. The reviewer inspected code and source statically,
not by running tests; this is the same reviewer as C1–C11, not a second human
reviewer. The substantive APPROVE stands with no required code correction.

The addendum still misstates two physical citations: at the pinned head,
`Proposal.Authority` is at `proposal.go:50` (not `:56`) and the base-to-head
diff has 21 changed files (not 22). These references are **not** adopted as
exact evidence; the fixed `NONE` constructor/schema/rederivation and 21-file
review scope were independently rechecked against the pinned code. Fresh
required PR CI passed on the final head and #251 merged without override. C12B and
hosted report-1.7 activation remain open.
