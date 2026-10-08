# ADR 0273: Deny target-owned suppression authority by default

Date: 2026-10-08
Status: accepted C7 code boundary with rollout conditions; operational deployment unqualified

## Context

ADR 0015 let a repository contain `.pqcscan-suppressions.json` with an owner,
justification and expiry. Those fields describe a claimed exception but do
not authenticate its author or bind an organization-approved decision. The
default engine used that file from the **scanned target** before posture
evaluation. The existing CLI test proved a target-supplied RSA suppression
could change an active RED result to GRAY; the hosted worker constructs the
same default engine. This violates the charter boundary that target content
cannot choose policy or suppress a finding. A Go test-file or debug label is
also only source context, never exception or production-action authority.

## Decision

The default CLI, selected local-policy scan, scanner-quality runner and
hosted worker no longer load suppression decisions from target files. Their
shared `engine.NewDefault` uses an explicit no-target-suppressions source.
The target file remains ignored as scan input, but its contents—including
malformed or expired entries—cannot alter findings, active counts, posture,
policy results or scan availability. Existing `suppression.Load` and
`suppression.Apply` remain available only as historical parser/application
groundwork and injected deterministic tests; they are **not** a product
authority source. No new CLI override or target-selectable fallback is added.

New hosted result validation rejects every suppression document, finding
`suppressed` flag and `suppression_id` claim until an authenticated immutable
job/lease-bound exception snapshot and independent acceptance recheck exist.
The dormant report-1.7 policy-evidence candidate likewise refuses such a
claim. A runner signature authenticates a runner assertion, not the
organization's exception approval. Standalone report schemas continue to
read historical suppressed reports; already accepted history is not
rewritten. Report 1.7 remains non-issuing, and source-role labels do not
change findings, RED or action applicability.

## Compatibility and rollout

This intentionally changes **new** default scans: a repository file that
formerly hid an active result is now inert, so the finding remains visible
and may restore RED. Old report files remain historical records, not evidence
of current exception authority. An older worker can still create a
suppressed result, but an upgraded receiver rejects it; drain or upgrade
older workers before enforcing this gate in an operational deployment.
No schema or migration changes are made in this slice. The release and
rolling-upgrade path require separate qualification before production use.

Future exceptions require authenticated tenant/actor approval, exact asset,
finding/rule, policy version and expiry, immutable job/lease snapshot,
revocation/renewal behavior, audit and receiver-side rederivation. A file
inside the scanned repository may be a **proposal** but cannot itself be
authority. That later workflow must be versioned and independently reviewed;
there is no automatic migration or fallback from ADR 0015 files.

## Evidence and remaining limits

Tests scan the same RSA repository with a syntactically valid and then a
malformed target-owned file; both retain the unsuppressed RED finding and
the malformed canary stays out of the report. Hosted result tests reject
document, flag and orphan-ID substitutions; existing unsuppressed results
continue to validate. The report-1.7 digest probe rejects a suppression
claim. Historical parser tests remain, but are not admission evidence.

This is a safety correction for new local and hosted results, not a
production-qualified exception service. Old-binary upgrade qualification,
C8–C12 and guarded C4B2B2B2 activation remain open.

## Independent review and rollout disposition

A non-author reviewer froze **APPROVE WITH CONDITIONS** for exact PR #245
code head `1904f5970d8f8df22bdddc76708a69b93032790b` on 2026-10-08.
The restricted decision stays outside Git; its SHA-256 is
`012070dc055a88f38a708bf28b99b2fa32df5a300c14bdeef8673aeb69900ae2`.
The reviewer statically traced every default CLI, selected local-policy,
scanner-quality, worker, hosted-result and report-1.7 candidate route and
confirmed the code closes target-owned suppression authority. They ran no
tests; local test records and GitHub CI are separate evidence. The approval
does not qualify a deployment or authorize an exception service.

The following conditions apply before an operational rollout:

1. **Workers first, or coordinated drain; receivers second.** Drain all old
   leases and pending signed outbox results before changing receiver
   validation. Release a new worker with a **distinct** version from old
   workers. The current source reports `app.Version = 0.100.0` for both the
   pre-change and candidate binaries, so the existing
   `PQC_API_RUNNER_VERSIONS` list cannot distinguish them yet. After the
   distinct version is released and the old work is drained, pin that list
   to the new version and prove old-version lease denial before enabling the
   new receiver. This list is checked at lease selection and result
   acceptance; it is **not** an mTLS authentication control. An already
   leased old worker may still retry a result, which is why draining is
   mandatory. Do not treat a version pin or a source commit alone as proof
   of running binary identity.
2. **Rollback is binary-only and ordered.** There is no schema or migration
   to reverse. Stop new leasing and preserve accepted history. Prefer
   recovery while retaining the C7 receiver and new-worker-only authority;
   reverting to the old receiver weakens the suppression boundary and
   requires explicit security approval and isolation of old workers. Never
   silently restore an engine that reads target-owned suppressions.
3. **The injection seam is a standing review gate.** Any future non-test
   caller of `engine.New` that supplies `suppression.Load`, or any new
   equivalent target-file loader, reopens the authority hole. A future
   exception source must be authenticated, immutable, tenant/job/lease-bound
   and independently reviewed before the default or hosted paths use it.

The [suppression-authority rollout plan](../SUPPRESSION_AUTHORITY_ROLLOUT.md)
states the preflight, stop conditions and rollback rehearsal. It is a plan,
not executed production qualification. Rejected suppressed submissions
should be investigated as possible version skew or forged authority, not
automatically relabelled as ordinary worker failures.
