# ADR 0194: Provider-change policy baseline and durable sources

## Status

Accepted and implemented as `PQC-043C2B4C3A`. The explicit baseline, forced-RLS persistence and production-class read sources are built and locally exercised with disposable PostgreSQL. Guarded policy replacement and approval authoring UI/API remain C3B; no production listener or live provider is qualified.

## Context

Browser governance requires an exact current organization/access-plane policy and, when required, a current independent approval. C1 classified those sources but local tests still used in-memory fixtures. A missing policy must not silently become a permissive default. At the same time, managed-local installation must work without external identity infrastructure and cannot require two administrators for ordinary baseline operations.

Letting a generic application insert arbitrary policy rows before the guarded authoring workflow exists would create a self-authorization path. Migration-time SQL also cannot compute the organization-bound SHA3-384 policy digest without adding an inappropriate database cryptography dependency.

## Decision

Define one product baseline through `BaselineBrowserChangePolicy`: schema 1.0, version 1, AAL1, maximum authentication age 900 seconds and no mandatory independent approval. The organization ID and access plane are included in the existing SHA3-384 policy digest. This is explicit persisted state, not runtime fallback.

Migration 075 adds `web_provider_change_policies` and `web_provider_change_approvals`. Both carry organization-bearing keys, forced RLS, strict fields/times, immutable history and no credential, token, assertion, cookie or private material. Approval rows have an exact policy foreign key and bind actor, distinct approver, command digest, policy digest and a maximum-five-minute lifetime. Additive migration 076 gives those foreign keys stable names and permits cascading deletion only when a database administrator performs controlled organization cleanup; application deletes remain prohibited by grants and the immutable trigger.

At this C3A boundary, the policy table accepts only the exact version-1 product baseline. The application role may select and initialize that constrained row; a deferred trigger requires matching immutable audit in the same transaction. Approval rows are runtime read-only. Database-administrator deletion exists only for controlled organization cleanup; updates remain prohibited.

`UpsertOrganization` computes both administration- and user-plane baseline digests, inserts missing rows and matching audit atomically, and does nothing to existing rows. Repeating provisioning does not duplicate policy or audit. Migration 075 deliberately does not invent digests through SQL or scan all existing tenants; an existing organization receives missing baseline rows on its next governed provisioning call. C3B must add an authenticated upgrade/backfill operation before a production upgrade is qualified.

Add separate `ProductionBrowserPolicySource` and `ProductionBrowserApprovalSource`. Policy reads select the latest visible version and recompute its SHA3-384 digest. Approval reads require exact organization, actor, command, current policy and canonical time, join the referenced policy/plane and reject missing or expired records. Browser governance now passes its canonical operation time and actor subject into these sources, removing source-clock and cross-actor ambiguity.

No UI/API policy editor, policy replacement, approval creation or posture-policy behavior is added. This policy controls authentication-provider changes only and cannot set RED, YELLOW, GREEN or GRAY.

## Consequences and next work

Every newly governed organization has explicit fail-closed provider-change policies for both access planes. Production browser governance can read current policy/approval from PostgreSQL instead of an in-memory fixture, while no unguarded runtime authoring path exists.

`PQC-043C2B4C3B` must add current-policy-authorized update proposals, expected-version conflict protection, impact review, optional exact independent approval, immutable receipts/audit, controlled existing-tenant initialization and private UI/API operations. C4 then adds production provider-test adapters; C5 adds retention/rate/browser qualification.
