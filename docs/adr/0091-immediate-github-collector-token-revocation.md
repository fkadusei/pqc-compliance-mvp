# ADR 0091: Immediate GitHub collector token revocation

## Status

Accepted as built, cloud-free qualified, and exercised in one exact governed live collector run. Crash-safe durable revocation recovery and production deployment qualification remain open.

## Context

A server-governed repository collector run lasts at most five minutes, while a GitHub App installation token can remain provider-valid for up to one hour. The broker caps the credential expiry presented to the collector, but that local timestamp does not shorten the provider token itself. After resolving one exact Git ref, the collector no longer needs provider authority. Waiting for run completion, relying on expiry, or leaving cleanup to operator action creates unnecessary residual authority.

The GitHub repository state source is the only collector component that holds the token and performs the provider read. The scanner, observation store, control plane, target, and provider response must not gain revocation authority or access to the token.

## Decision

The GitHub repository state source revokes the installation token immediately after its single exact ref request and before returning provider state for observation acceptance.

- Revocation is attempted after successful, rejected, failed, or caller-cancelled provider I/O whenever credential issuance succeeded.
- Cleanup uses a new bounded context independent of caller cancellation and the already bounded provider client timeout.
- At most two DELETE requests target the fixed provider `/installation/token` endpoint. The first ambiguous network or provider failure may be retried with the same token.
- HTTP 204 means revoked. HTTP 401 or 403 means the token is already unusable and is also closed success. Redirects, other statuses, repeated transport failure, or body-close failure fail the collection.
- A revocation failure produces fixed `PROVIDER_UNAVAILABLE` FAILED coverage and prevents normalized observation acceptance. It cannot become complete coverage or GREEN.
- Tokens, JWTs, provider bodies, raw errors, paths, and credentials remain memory-only and absent from audit, reports, PostgreSQL, output, and test evidence.
- The broker may retain a now-invalid cached token until its in-memory entry expires. Once a terminal outcome commits, control-plane authority prevents another provider issuance path; if outcome persistence and cleanup both fail, the active run remains a durable recovery gap. No fallback or token refresh occurs during cleanup.

The opt-in governed live gate uses PostgreSQL, authenticated control-plane HTTP routes, independent broker reauthorization, imported-key KMS signing, exact GitHub ref resolution, immediate 204 revocation, normalized observation acceptance, terminal COMPLETE coverage, and immutable scan-job dispatch. It retains only safe run, job, commit, CloudTrail, and GitHub request identifiers.

## Consequences

- Normal and cancellation paths reduce provider-valid token lifetime to the single acquisition operation plus bounded revocation propagation.
- Provider revocation is now part of successful coverage. An unavailable revocation endpoint fails closed even when the ref read succeeded.
- The change is additive to behavior and requires no stored schema or migration.
- SIGKILL, node loss, network partition beyond the bounded retry, or broker or collector crash can still strand a token until GitHub expiry. Production requires a durable revocation outbox or reconciliation worker keyed by secret-free run and token handles plus incident telemetry.
- ADR 0092 now applies equivalent immediate cleanup to the separate scan-worker credential path. Crash-time uncertainty remains common to both paths.

## Rejected alternatives

- Treat the five-minute local authority expiry as provider-token revocation.
- Persist the installation token so the control plane can revoke it later.
- Let provider responses, scan targets, or observations select a revocation endpoint.
- Revoke only after observation or outcome persistence, which retains unnecessary authority longer and misses intake failures.
- Ignore revocation failure and report COMPLETE coverage.
