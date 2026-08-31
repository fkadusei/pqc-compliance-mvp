# ADR 0134: Production local lifecycle and revocation

## Status

Accepted and implemented for `PQC-043C2A2B2A` with source 0.65.0. Expected-version disable/remove, idempotency, final-administrator protection and atomic revocation are built and exercised against disposable PostgreSQL. Password change, recovery, browser routes and production activation remain unavailable.

## Decision

Production local lifecycle mutations use strict `DISABLE` and `REMOVE` requests containing an organization, immutable request ID, exact actor identity and actor credential/lifecycle/revocation versions, exact target lifecycle version, action and UTC time. Actor and tenant authority must be supplied by the future authenticated domain handler, never browser fields. Self-mutation is denied.

Migration 035 adds immutable forced-RLS receipts and grants only the account/principal columns required by this lifecycle. A transaction takes a tenant/request advisory lock, returns exact replay, rejects changed reuse, locks all active organization administrators in deterministic order, revalidates the active exact-version actor and target, and refuses to remove the final active administrator. Disable and remove advance credential, lifecycle and principal revocation versions atomically, invalidating existing session references. Removal additionally erases every verifier, policy and blocklist field. The receipt, minimized actor-attributed audit and state mutation commit together.

The lifecycle does not reactivate disabled accounts. Recovery and password change are separate operations because they accept new password authority and require additional screening, reuse checks and recovery-custody rules. No browser or setup route invokes this code.

## Consequences

The platform can now revoke production-managed local accounts without leaving valid sessions or verifier material on removed accounts. `PQC-043C2A2B2B` adds password change and governed recovery. `PQC-043C2A2C` composes the completed lifecycle behind the private browser profile, while `PQC-043C2A3` remains the only production activation authority.
