# ADR 0135: Production local password change

## Status

Accepted and implemented for `PQC-043C2A2B2B1` with source 0.66.0. Current-password change is built and exercised against disposable PostgreSQL. Governed recovery, browser routes and production activation remain unavailable.

## Decision

Password change is a self-service credential ceremony distinct from administrator disable/remove and operator recovery. The request binds tenant, request ID, account, canonical username, immutable application subject, a one-use server-issued local-form intent digest, privacy-minimized source digest, exact credential/lifecycle/principal-revocation versions and UTC time. Current and new password bodies are explicitly excluded from JSON, receipts, audit and persistence.

The provider checks an existing receipt before screening or hashing so an exact completed replay remains available after restart or blocklist change. A new request screens the proposed password through the current production blocklist, creates a fresh Argon2id verifier and enters a serializable transaction. The transaction returns exact replay, rejects changed request reuse and rejects reuse of one intent under another request ID. It revalidates the active exact account/subject/username/versions and throttle state, verifies the current password with real/dummy bounded work, rejects reuse of the current password, installs the fresh verifier and atomically advances credential, lifecycle and principal-revocation versions. Existing sessions fail immediately; the result supplies the new version reference for future session rotation.

Migration 036 stores immutable forced-RLS safe request/outcome receipts with a tenant-unique intent digest. Receipt, verifier replacement, revocation and minimized audit commit together. Public authentication failures remain generic; a safe password-reuse rejection may guide the authenticated user.

## Consequences

Production local credentials can be rotated without retaining password bodies or leaving old session authority. `PQC-043C2A2B2B2` adds operator-governed one-use recovery with its own custody, expiry and failure semantics. No browser route invokes password change yet.
