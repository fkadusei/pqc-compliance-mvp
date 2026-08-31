# ADR 0146: Durable production recovery adapters and private registration

## Status

Accepted and implemented for `PQC-043C2A2C2B2C2` with source 0.77.0 and migrations 042/043. The adapters are built and disposable-PostgreSQL exercised. Browser form issuance, full runtime composition, a deployable private listener and production qualification remain planned.

## Context

ADR 0145 defines closed handlers but intentionally supplies no durable form, session-step-up or recovery-authority adapter. Reusing evaluation memory forms or the evaluation BFF would create fallback and restart gaps. Storing a cookie, bearer, password, file path or raw form would violate the charter. Registration must not trust a partial or caller-edited route list.

## Decision

Create a neutral `recoveryform` schema used by BFF and persistence without import cycles. Migration 042 stores only purpose-labelled form/binding digests and kind-specific safe server authority under forced tenant RLS. Separate immutable recovery authority rows bind peer administrator, target and exact versions. Same-tenant account foreign keys, bounded active rows, exact create replay, changed replay conflict and serial one-row consumption apply. Migration 043 prevents clearing or rewriting `consumed_at`; the application role receives no update on authority and only that single form column. Secret/body/path columns are absent.

The tenant-bound PostgreSQL adapter also resolves coordinator authority and exact issuance state. A production managed-local session adapter resolves the opaque session through the locator, reloads current session/principal/account state, requires exactly one organization-administrator role, verifies CSRF, custody, credential/revocation/expiry and then proves current password through the real throttled provider. It emits only safe actor versions.

Private route registration compares every field and order of the generated six-route administration set before constructing an isolated recovery-begin/completion child mux. User, evaluation, partial, reordered or substituted sets fail without producing a handler; the caller can mount the completed child atomically.

## Consequences

The recovery handler dependencies survive restart and have concrete tenant isolation and least privilege without secret persistence or fallback. These adapters do not issue forms or create a listener. `PQC-043C2A2C2B2C3` must compose the real graph, issue the two form types and qualify private TLS browser, restart, file and dependency-recovery behavior before any deployment claim.
