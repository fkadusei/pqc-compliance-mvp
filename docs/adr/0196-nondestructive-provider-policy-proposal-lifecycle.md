# ADR 0196: Non-destructive provider-policy proposal lifecycle

## Status

Accepted and implemented as `PQC-043C2B4C3C`. Exact-current active filtering, equivalent-proposal suppression, append-only withdrawal, bounded derived history and explicit edit/reset/activate UX are built and locally exercised. Production retention and supported-browser breadth remain C5; no live identity provider is qualified.

ADR 0198 later permits only a bounded database-operator retention command to remove sufficiently old expired proposals while preserving current policies, minimized provider tests and immutable audit. There is still no browser/application delete operation or privilege.

## Context

ADR 0195 correctly made policy versions immutable, but the first UI described replacement as “Review policy change” without an explicit edit action and had no withdrawal. Its active query excluded applied/expired proposals but did not require the proposal's prior version/digest to equal the current policy. Several stale proposals could therefore appear actionable. Repeated equivalent review requests also produced visual clutter.

Deleting the active policy or its historical versions would create an authorization gap, destroy audit evidence and invite fallback behavior. Deleting proposal history would hide administrative activity. The safe product behavior is append-only replacement and append-only cancellation.

## Decision

Keep every policy version non-deletable. **Edit policy** opens the existing guarded replacement form. **Reset to baseline** fills AAL1/900 seconds/no mandatory approval and still creates a normal impact proposal; it is disabled when already at baseline. **Activate policy version** replaces the ambiguous apply label. No delete route or database privilege is added.

An actionable proposal must be unexpired, unapplied, unwithdrawn and bound to the exact current organization/access-plane policy version and SHA3-384 digest. Within one tenant advisory lock, a semantically equivalent active proposal by the same actor/current policy/proposed policy is returned rather than duplicated. A different request identity never overwrites the original record.

Add migration 079 and an actor-only **Withdraw proposal** operation. Withdrawal stores only exact proposal authority and safe timestamps under forced RLS, immutable receipt/audit and composite tenant/proposal/plane/actor/command/current-policy foreign key. It deletes nothing, cannot target another administrator's proposal and races atomically against activation. Exact replay returns the original receipt; changed replay, applied/expired/already-withdrawn or substituted proposals close.

Add a separate newest-first history projection capped at 64 records. The server derives one status: `AWAITING_APPROVAL`, `READY_TO_ACTIVATE`, `APPLIED`, `WITHDRAWN`, `SUPERSEDED` or `EXPIRED`. The existing active endpoint remains backward-compatible but now returns exact-current actionable proposals only. The UI shows active count separately and keeps all non-actionable records in collapsed history.

This lifecycle controls authentication-provider administration only. It does not delete or reset cryptographic posture policy, execute OPA/Rego or affect RED/YELLOW/GREEN/GRAY.

## Consequences and next work

Administrators receive a clear edit workflow without sacrificing audit history, and stale or repeated proposals no longer flood the actionable list. History growth is deliberately bounded only at read time in this slice. C5 must implement governed retention/cleanup, distributed rate controls and supported-browser qualification. The immediate feature slice remains `PQC-043C2B4C4` production provider-test adapters.
