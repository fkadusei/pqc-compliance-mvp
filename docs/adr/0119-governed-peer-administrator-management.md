# ADR 0119: Governed peer-administrator management

## Status

Accepted and implemented for `PQC-043C1C3` in source version 0.56.0. Evaluation-only peer-administrator inventory, add, disable and remove operations are locally qualified through real Chrome and forced-RLS PostgreSQL. Production identity, MFA and enforced two-person approval remain planned.

## Context

The local profile supported multiple installer-provisioned administrators and self-service password/recovery, but an authenticated administrator could not safely inspect or manage peers. A generic settings endpoint, browser-selected tenant/actor, unverified high-impact session, non-atomic audit/idempotency or returning a reusable activation secret would violate the administration charter.

## Decision

- Reserve `/admin/*` as BFF-owned routes. Local mode exposes a bounded server-rendered administrator list plus distinct add, disable and remove forms; OIDC mode does not gain local-account routes.
- Every form requires a live organization-admin session, matching CSRF cookie, one-time HttpOnly form binding and current-password step-up under the shared Argon2 concurrency ceiling. Server state supplies tenant, actor account/subject/roles and actor/target versions.
- Self-disable/remove is prohibited. Existing deterministic active-admin locks preserve at least one active administrator under concurrent peer mutations.
- Add creates exactly one pending organization-administrator mapping. Its 256-bit activation credential is returned once in a no-store evaluation response, while PostgreSQL stores only the purpose-labelled digest. Exact receipt replay never reveals it again.
- Disable/remove require typed confirmation and exact target lifecycle version. Removal erases verifier/recovery/activation material but retains identity, receipt and audit history.
- Migration 031 adds immutable forced-RLS, INSERT/SELECT-only mutation receipts. The validated safe request excludes passwords and bearer bodies; exact replay returns the original safe outcome and changed request reuse conflicts. Mutation, receipt and minimized actor audit commit in one serializable transaction.
- The receipt and BFF contracts reserve a future approval/step-up seam but do not claim MFA or two-person enforcement.

## Consequences

The local evaluation administration lifecycle is complete through peer management. Activation handoff is intentionally evaluation-only and must use an approved temporary channel. Production federation manages immutable external identities instead of copying this local secret handoff. `PQC-046B` is now the next slice: the broader role-aware read-only administration shell and provider/configuration health inventory.

## Rejected alternatives

- Generic settings JSON, direct SQL or browser-provided tenant/actor/role authority.
- Mutations authorized by session possession without current-password step-up.
- Self-removal, deletion of audit identity, or weakening the final-admin guard.
- Persisting activation bearer bodies for replay or displaying them again.
- Claiming current-password verification as production phishing-resistant MFA.
