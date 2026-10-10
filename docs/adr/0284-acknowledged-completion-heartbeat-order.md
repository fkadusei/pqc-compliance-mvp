# ADR 0284: Preserve acknowledged completion across a late heartbeat

Date: 2026-10-10
Status: bounded C12B2B2B1 consumer fix; scoped non-author static approval, final-head CI separate

Race-enabled local policy acceptance exposed an existing worker ordering
problem: publish could validate a positive receiver receipt and remove the
exact outbox item, then a heartbeat racing the now-closed lease returned 409.
The final session.stop error replaced success although acceptance and outbox
cleanup had completed.

Only after publish returns nil (receipt validation AND outbox deletion passed),
stop heartbeat and preserve acknowledged completion. All pre-acknowledgment
heartbeat, submission, receipt and outbox failures remain unchanged. No arbitrary
409 becomes success. Server validation remains acceptance authority; ambiguous
uploads retain their exact signed retry path.

A channel-coordinated unit test orders the conflict rather than relying on sleeps:
positive acknowledgment/completed outbox succeeds; rejected submission and
wrong-job receipt fail and retain the item. The fake models acknowledgment
delivery despite context cancellation, not authentication or every network
interleaving. The real local policy pipeline is also race-tested.

PR #256's frozen non-author decision approves this fix at `ad365cf2…` within
the same scope and conditions recorded in ADR 0283. No reviewer-executed test
or second human reviewer is claimed. The frozen review's "timer-free" wording
is not adopted: the test uses a 100-ms heartbeat interval and bounded three-/
five-second timeouts, with channels coordinating submission/heartbeat order.
It proves the selected ordering, not all timing/network interleavings. The
original decision remains unchanged and restricted; final-head CI is separate.

No signature format, server lease/key/policy admission, cancellation rule,
posture, remediation or 1.7/1.3 activation changes. Reviewed exact binaries
and C7 rollout are still required; version labels are not artifact identity.
This is a current consumer outcome fix, not production qualification.
