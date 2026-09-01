# ADR 0156: Atomic managed-local production activation

## Status

Accepted and implemented for `PQC-043C2A3C` with source 0.87.0 and migrations 055–056. The contract and disposable-PostgreSQL lifecycle are built and locally exercised. No production browser/listener packaging, external identity/MFA activation, break glass or production qualification is added.

## Decision

Each organization has at most one lifetime installer bootstrap authority. The caller creates one 256-bit opaque `local-activation` value through the registered browser-correlation profile and passes only its SHA3-384 purpose-labelled digest into forced-RLS persistence. The body remains in private installer custody, is never stored or audited, expires within thirty minutes and moves exactly from `ACTIVE` version 1 to `CONSUMED` version 2. Provisioning cannot reopen or replace it.

Activation accepts one bootstrap body plus an exact server-authored expectation for the latest unrevoked/unexpired proof set. In one all-or-none transaction it reloads and locks the bootstrap, latest staged configuration, proof receipts, group, memberships and both proven staged accounts/principals. It then activates the exact configuration and group, promotes only the primary and recovery accounts, advances group/lifecycle/principal revocation versions, consumes bootstrap, inserts one immutable receipt and records minimized audit. Additional group members remain STAGED and non-authoritative until separately proven and activated.

The activation transaction uses an organization advisory lock and exact row-count checks. Identical concurrent requests produce one result and one replay; changed reuse or a second activation conflicts. Wrong/expired capability, expired/revoked proof, superseded configuration, changed group/account/version or cross-tenant authority fails before commit. Deferred PostgreSQL constraints reject active configuration or consumed bootstrap without a matching receipt. The receipt trigger binds exact request/outcome keys to current proof and final rows. Partial direct-SQL updates roll back.

An active configuration changes the derived administration route classes from `SETUP` to `ADMIN_READ` plus `ADMIN_MUTATION`. No production listener exists in this slice, so this is route authority closure rather than a public endpoint claim. Managed-local authentication and session resolution derive administrator role only from the active group; stored account roles cannot regain authority. The installer is not a member or runtime dependency.

## Consequences

Restarts cannot reopen setup because the consumed bootstrap and unique activation receipt are durable. The exact two proven administrators can authenticate normally; an unproven staged member cannot. The next slice must exercise the complete private browser/bootstrap/proof/activation/restart/replay flow and approved deployment controls before any production qualification claim.
