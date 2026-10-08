# C7 suppression-authority rollout plan

Status: **not executed or production qualified**. ADR 0273 and the frozen
non-author PR #245 decision define the safety boundary. This plan does not
grant deployment approval and must be adapted to an exact approved profile.

## Why order matters

The new worker does not honor `.pqcscan-suppressions.json` in target source.
The new receiver rejects all suppression claims. An old worker can still
create a suppressed signed result, so installing the new receiver first can
strand an in-flight job and raise `failure_count` without accepting it.
No database migration is involved; history is not rewritten.

`PQC_API_RUNNER_VERSIONS` is a lease-selection and result-acceptance
compatibility list, **not** mTLS authentication or binary attestation. Both
old and candidate source currently report `0.100.0`; pinning that value
cannot separate old from new. A distinct, reviewed worker version and exact
released-artifact identity are prerequisites. The app-version change and
release are not part of PR #245.

## Required preflight and controlled sequence

1. Inventory exact API/worker artifact digests, worker versions, active
   leases, queued jobs and durable outbox submissions. Verify the next worker
   release has a distinct version and the C7 no-target-suppression behavior.
   If any identity or pending-work count is unknown, **stop**.
2. Pause new leasing. Drain or explicitly reconcile every old lease and
   pending signed outbox result under the existing receiver. Do not discard
   an uncertain result merely because the old worker has stopped.
3. Replace workers with the distinct C7 release. Test a controlled valid
   and malformed target-owned suppression file: the finding must remain
   active/RED, and no file content may leak into a report. Prove the exact
   released image/binary identity; source or a version string alone is not
   enough.
4. In the same controlled window, set `PQC_API_RUNNER_VERSIONS` to **only**
   that new version. Demonstrate old-version lease refusal at the lease
   boundary, new-version lease success, and rejection of an old suppressed
   submission. This check does not replace workload mTLS identity.
5. Deploy the new receiver only after the old work is drained and the
   version gate has been proved. Resume leasing gradually. Observe rejected
   suppression claims, job failure counts, pending outbox retries and
   accepted unsuppressed reports; stop on unexplained divergence.

## Rollback and stop conditions

Pause leasing before any rollback. There is no schema rollback. Preserve
accepted reports and receipts. A receiver-only binary rollback restores a
weaker acceptance rule, so it requires explicit security approval, proof
that only the new C7 workers can submit, and an auditable time bound; it is
not the automatic response to failed jobs. Do **not** silently roll the
worker engine back to target-owned suppression loading. If safe isolation
cannot be shown, keep scans stopped and investigate instead of restoring
target-controlled exception authority.

Rehearse old/new lease, suppressed submission, exact retry, receiver
rollback, worker rollback refusal, outage and recovery in a disposable
environment before an approved deployment. Retain sanitized evidence and
independent approval for the exact profile; neither PR CI nor this plan
supplies those live qualifications.

Any future `engine.New` loader or exception snapshot is a new authority
source. It must be authenticated, immutable, tenant/asset/rule/finding/
policy/job/lease-bound, expiry- and revocation-aware, audited, receiver-
rederived and independently reviewed. Target files may propose exceptions
but can never grant them.
