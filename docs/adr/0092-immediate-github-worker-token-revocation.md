# ADR 0092: Immediate GitHub worker token revocation and crash limit

## Status

Accepted as built, cloud-free qualified, and exercised through one exact live worker scan with signed PostgreSQL acceptance. Durable crash recovery and production deployment qualification remain open.

## Context

The scan worker materializes an immutable Git commit through multiple GitHub commit, tree, and blob requests. Its broker-issued installation token can remain provider-valid longer than the scan-job lease, even though the token is no longer needed once source acquisition finishes. Cancellation, provider rejection, workspace failure, or a successful download must not silently leave that authority available until provider expiry.

Unlike the repository collector in ADR 0091, one worker acquisition can refresh a near-expiry credential while traversing a bounded repository. Cleanup must therefore account for every distinct token issued during one acquisition without allowing unbounded token creation.

GitHub's revocation endpoint authenticates with the installation token being revoked. If both worker and broker lose the token, an opaque digest or run identifier cannot actively revoke it. A claim of crash-safe active revocation without retaining encrypted credential material would be false.

## Decision

`GitHubAPISource` owns immediate cleanup for its provider credentials.

- One acquisition tracks at most four distinct installation tokens in memory. It refuses another refresh before requesting a fifth token.
- After commit, tree, and blob materialization completes or fails, every issued token is revoked before `Materialize` returns. Workspace inspection and deterministic scanning therefore start only after closed provider cleanup.
- Cleanup uses cancellation-independent contexts bounded by the configured provider-client timeout. Each token receives at most two fixed `/installation/token` DELETE attempts.
- HTTP 204, 401, or 403 is closed success. Redirects, other statuses, repeated network failure, or response-close failure are cleanup failures.
- Cleanup attempts every tracked token even if another token fails. Any unresolved token overrides simultaneous provider-data errors, fails acquisition with a fixed generic error, triggers workspace removal, and cannot produce a signed result or GREEN posture.
- Token strings, JWTs, responses, source paths, and raw errors remain absent from jobs, PostgreSQL, outboxes, reports, audit, logs, and retained evidence.
- The broker may retain an invalid cached token in memory, but a terminal job outcome prevents reuse. No fallback or token refresh occurs during cleanup.

The opt-in live gate seeds a collector-created immutable job, registers only public runner verification keys, leases the job through authenticated control-plane HTTP, independently reauthorizes broker access, materializes exact Git objects, revokes the provider token, scans a private workspace, removes source, signs with evaluation in-memory ML-DSA-65 plus Ed25519 keys, durably stages the exact submission, validates PostgreSQL acceptance, removes the outbox object, and denies post-completion credential reuse.

## Crash-recovery conclusion

This slice does not persist provider tokens. A future secret-free revocation-uncertainty ledger may store only organization/run/lease/provider identities, a one-way token fingerprint, issuance/expiry times, attempt state, and safe audit correlation. It can quarantine new work, alert, and prove expiry, but it cannot actively call GitHub revocation after token loss.

If active crash-time revocation is mandatory, a separate approved broker-custody design must retain the token encrypted under a non-exportable key with strict tenant/run binding, TTL, read/revoke-only access, immutable audit, automatic destruction, replay closure, HA, and incident approval. That new secret-persistence trust boundary requires its own ADR and threat review.

## Subsequent refinement

ADR 0093 supersedes worker cleanup ownership and the previously planned ledger state. The worker no longer sends provider DELETE requests directly. PostgreSQL appends secret-free AUTHORIZED/ISSUED state, the control plane matches credential ID and fingerprint before provider egress, and the isolated broker performs revocation before CLEANUP_CONFIRMED. A different lease for the same repository is quarantined until confirmation or provider expiry. ADR 0094 provides collector parity and both exact evaluation gates pass. ADR 0095 keeps secret-free quarantine as the built/default profile and reserves encrypted recovery behind separate implementation gates.

## Consequences

- Normal, failure, and cancellation paths minimize provider-valid authority before untrusted scanning begins.
- The worker's durable signed-result outbox remains credential-free and unchanged.
- No schema or PostgreSQL migration is introduced by immediate cleanup.
- SIGKILL, node loss, or simultaneous worker/broker loss can still strand a token until GitHub expiry. The system must report this as uncertain revocation, never as confirmed cleanup.
- Production must choose between bounded expiry quarantine and encrypted broker-custody recovery rather than claiming both active revocation and zero credential persistence.

## Rejected alternatives

- Rely on the local lease expiry as if it revoked GitHub authority.
- Persist tokens in the worker result outbox or control-plane database.
- Continue scanning after token revocation cannot be confirmed.
- Request unlimited replacement tokens during one acquisition.
- Claim that a token digest can authenticate GitHub's revocation endpoint.
