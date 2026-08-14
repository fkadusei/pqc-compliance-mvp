# ADR 0040: Worker lease renewal, cancellation, and classified failure

- Status: Accepted
- Date: 2026-08-14

## Context

The supervised worker could lease, scan, sign, persist, and upload one result, but its lease had a fixed expiry. Long scans could lose authority, administrators could not stop running work, and target failures had no explicit durable control-plane transition. Sending raw errors would create a secret-disclosure and log-injection path, while allowing a runner to choose arbitrary state would weaken control-plane authority.

## Decision

The worker sends an authenticated heartbeat immediately before acquisition and periodically while work remains active. PostgreSQL binds renewal to the exact organization, authenticated runner, job, lease, attempt, active state, and immutable job deadline. Renewal is monotonic and cannot resurrect expired or terminal authority.

Administrator cancellation records intent. Queued work becomes `CANCELLED` immediately. Running work remains `RUNNING` until the next authenticated heartbeat atomically closes the lease and records `CANCELLED`; stale-lease reaping also honors the request. The worker then cancels collection, cleans source, and does not sign or upload a result.

Worker failures use a closed stage and code vocabulary with a boolean retry classification. The contract contains no message, stack trace, provider response, source path, or arbitrary details. In one serializable transaction, the control plane writes one immutable report per attempt, closes the lease, increments the failure count, and applies its configured maximum-attempt policy:

- retryable and below the limit: `RUNNING -> QUEUED`;
- retryable at the limit: `RUNNING -> DEAD_LETTERED`;
- non-retryable: `RUNNING -> FAILED`.

Exact report retries return the original decision. Changed reuse or a second report for one attempt conflicts. Upload failures are not converted to scan failures: the complete hybrid-signed result remains in the existing durable outbox and renews its original lease before retry.

## Consequences

- Long-running work retains explicit bounded authority.
- Cancellation state describes what has actually been observed, not merely requested.
- Raw operational errors cannot enter the API, audit log, or database through this path.
- Target failures do not consume the supervisor's infrastructure-failure budget after the server records their disposition.
- Production still requires workload identity or mTLS, sandbox/resource enforcement, metrics/readiness, short-lived provider credentials, non-exportable signing, and an authorized dead-letter recovery workflow.
