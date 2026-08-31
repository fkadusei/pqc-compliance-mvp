# ADR 0136: Production local governed recovery

## Status

Accepted and implemented for `PQC-043C2A2B2B2` with source 0.67.0. Peer-operator recovery is built and exercised against disposable PostgreSQL. Browser delivery, production activation and emergency break glass remain unavailable.

## Decision

Ordinary recovery is a peer-administrator operation, not self-service, email delivery or break glass. An active exact-version organization administrator issues a 256-bit opaque capability outside PostgreSQL and supplies only its purpose-labelled SHA3-384 digest, target account/lifecycle version and at-most-30-minute expiry. Self-targeting is denied. Starting recovery requires the target to be active or disabled, preserves that return state, transitions to non-authenticating `RECOVERY_PENDING`, advances credential/lifecycle/principal revocation and immediately invalidates sessions. Deterministic locks prevent recovery from removing the final active administrator.

Completion presents the opaque capability and a proposed password. Receipt preflight preserves exact completed replay before screening. The new password passes the production blocklist and cannot equal the current verifier. The transaction validates exact recovery state and credential/lifecycle/revocation versions, enforces expiry and at most ten failures, compares the capability in constant time, installs a fresh Argon2id verifier, restores only the recorded active-or-disabled state, advances all revocation versions again and clears every recovery field. Begin and completion each use immutable forced-RLS receipts and safe audit; recovery/password bodies never persist.

Migration 037 adds explicit recovery state/constraints, tenant-unique active recovery digest, bounded failures, return-state preservation, column-scoped update authority and immutable receipts. Completion audit attributes the initiating administrator at begin and the constrained recovery capability at completion without impersonating the recovered user.

## Consequences

The production local account/verifier lifecycle is now complete at the provider/PostgreSQL boundary. `PQC-043C2A2C` must compose it behind private authenticated browser/installer routes, governed capability delivery and blocklist distribution before any production login claim. Single-administrator recovery requires the separately planned installer/break-glass ceremony and cannot silently weaken peer recovery.
