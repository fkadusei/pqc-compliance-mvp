# ADR 0203: Supervised web custody readiness and reconciliation

- **Status:** Accepted; implementation built and cloud-free tested
- **Date:** 2026-09-14
- **Slice:** `PQC-043C2B4D4B`

## Context

ADRs 0200/0201 provide restart-safe D2 authentication-intent and D3 session-token ledgers. ADR 0202 provides a concrete external Vault material adapter whose profile assertion expires after a bounded time. The remaining components can clean up abandoned, revoked or expired material, but no single runtime authority continuously verifies Vault and runs both reconcilers. A deployable listener must not report READY merely because Vault passed once at startup or because one of the two ledgers is healthy.

The watchdog cannot receive tenant, reference, provider or material input. It cannot leak safe-but-sensitive digests, counts or raw dependency errors through probes/events. A failure must not terminate liveness or trigger fallback, but it must close readiness immediately. One failing ledger must not indefinitely starve cleanup in the other.

## Decision

Add `internal/webcustody` with two narrow layers:

1. `Reconciler` is constructed from one already deployment-bound `ProfileValidator`, D2 `AuthenticationIntentReconciler` and D3 `SessionTokenReconciler`. Every cycle uses one 1-to-30-second context, verifies the exact external custody profile first, then attempts both bounded ledgers sequentially. Both ledgers must return structurally valid, zero-pending, non-saturated results and the profile must still be current at cycle completion. A full batch is conservatively treated as possible remaining work; readiness opens only after a later non-saturated cycle. Profile failure skips material operations. Failure in one ledger does not prevent the other ledger attempt, but the cycle as a whole fails with one fixed error.
2. `Supervisor` runs one cycle immediately and never overlaps cycles. Complete success opens readiness and resets failure count. Any error, invalid result, changed profile-age contract or currently stale profile closes readiness on the first occurrence. Liveness stays open while retry uses bounded exponential backoff and caller-supplied jitter clamped to 50-150 percent. Polling, backoff and shutdown have reviewed bounds. Cancellation reaches the active cycle; an unresponsive dependency returns a fixed shutdown-timeout error after grace plus abort wait.

The supervisor freezes the adapter's maximum profile age at construction. Maximum jittered normal polling must remain below that age. `Status` contains only running/ready, consecutive-failure count and UTC attempt/success times. It rechecks the current adapter freshness on every call, so a stalled supervisor cannot project READY after the D4A assertion expires. Lifecycle events contain fixed codes, failure count and next delay only.

ADR 0202 preflight is adjusted additively: a refresh preserves still-fresh prior authority while the network check is in progress, avoiding a deliberate availability gap on every poll. A failed refresh clears authority before returning. `Destroy` remains terminal and cannot be reversed by an in-flight preflight.

## Authority, data and failure behavior

All tenant, plane, origin, provider, reference and PostgreSQL authority remains frozen inside the D2/D3 stores and D4A adapter before D4B construction. Runtime cycles accept only server UTC time. Results expose bounded aggregate counts internally but those counts do not enter `SupervisorStatus` or lifecycle events.

No token, nonce, verifier, cookie, callback, Vault token, ciphertext, reference, digest, provider body, raw error, private key or tenant identifier enters supervisor state or events. The component creates no network listener, database table, secret store, log sink or posture decision. It never changes RED, YELLOW, GREEN or GRAY.

Vault/profile failure closes readiness and skips reconciliation. A D2 or D3 dependency failure still permits the other cleanup attempt, then closes readiness and retries. Cancellation or malformed dependency output becomes the same fixed unavailable result. There is no memory/file/managed-local/provider fallback.

## Crypto agility

D4B introduces no cryptographic operation. It supervises ADR 0202 profile `vault-transit-aes256-gcm96-kvv2-v1` through a provider-neutral freshness contract and cannot select or alter the algorithm. Unknown, changed or stale profile authority fails closed. Jitter is injected scheduling behavior, not security or identity entropy; D4C must supply the reviewed deployment implementation.

## Consequences and limitations

Cloud-free race tests cover immediate cycle order, both-ledger attempt after one failure, profile-first denial, malformed results, exact time/cancellation, cycle timeout, typed-nil sources, non-overlap, immediate readiness closure/recovery, bounded jitter/backoff, live profile recheck, maximum-age mutation, concurrent Serve denial, terminal shutdown bounds and secret/error absence.

This is a no-listener supervisor contract. It is not a released service, real Vault/PostgreSQL outage drill, direct-TLS composition, authenticated gateway, HA/load result or production qualification. D4C must join D1 listeners, D2/D3 PostgreSQL stores, D4A Vault/TLS configuration and this supervisor into an explicit direct profile. D4D retains authenticated-gateway and signed packaging. B4E retains live dependency/provider qualification and independent approval.
