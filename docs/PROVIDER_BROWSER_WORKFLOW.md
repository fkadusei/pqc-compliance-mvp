# Private provider-change workflow

ADR 0178 added the evaluation [Test Provider API](openapi/provider-test.openapi.json), coordinator and Strict-cookie callback bridge; ADR 0179 subsequently joined real local OIDC, browser/static UI and PostgreSQL. ADR 0197 adds the production-class resolver and explicit production coordinator/handler admission for OIDC, SAML-brokered and LDAP tests. ADR 0198 adds distributed authenticated admission, an outer deadline, bounded operator retention and three-engine browser evidence. The trusted coordinator passes verified facts to `CompleteProviderTestAttempt`; browsers never call that internal proof API. Migration 070 requires the test record, completion marker and B3D2 confirmation receipt to commit together. Deployment-specific sources/listeners and live qualification remain B4D/E.

## Capability and audience

B3D2/B3D3 provide the guarded provider workflow/UI. ADRs 0190-0193 add runtime admission/status, source separation and managed-local grant/custody. ADRs 0194/0195 add durable guarded policy authoring; ADR 0196 adds exact-current proposal filtering, duplicate suppression, append-only withdrawal and bounded history. ADRs 0197/0198 add exact production test-source admission plus bounded rate/retention/deadline/browser-engine operations. Deployment-specific source implementations and listeners remain B4D/E; no live provider is qualified.

## What an administrator will do

The B3D3 private UI implements all four controls below. It generates request IDs, holds confirmations only in adapter memory and offers no credential-body configuration input. The synthetic preview cannot change authentication; the disposable authenticated lab exercises the guarded evaluation flow. Production adapters/listeners remain B4 work.

1. Create a provider candidate without making it active.
2. Complete a separately authenticated provider test; the request contains only its governed reference, never proof claims or credentials.
3. Confirm enabling the tested configuration.
4. If needed, explicitly confirm rollback within the governed rollback window.

One current administrator is sufficient under the baseline policy. Additional approval, stronger assurance or fresh authentication applies only when organization policy requires it. No outage causes fallback to a previous authentication method.

## API contract

See [the mutation OpenAPI contract](openapi/provider-mutations.openapi.json), [read contract](openapi/provider-admin.openapi.json) and [ADR 0173](adr/0173-private-provider-mutation-workflow.md).

For each action (`create`, `test`, `enable`, `rollback`), POST the strict command to `/admin/api/identity-providers/confirm/{action}`. Submit the same command to `/admin/api/identity-providers/execute/{action}` with the returned `X-Provider-Confirmation`. Both requests require the private HTTPS origin, same-origin Fetch Metadata, host-only session/CSRF cookies and matching `X-CSRF-Token`. The body is exact `application/json`, maximum 32 KiB. Unknown/duplicate fields, proxy identity headers and public registration are rejected. Confirmation responses are no-store; never put confirmations or CSRF values in URLs, logs or browser storage.

For `enable`, the database also resolves a schema-1.1 capability for the exact candidate from deployment authority. For `rollback`, it does so when the retained target is external. The browser never sends this object. Failure returns a closed conflict and commits no transition. Exact committed replay returns the original receipt without asking the deployment source again.

Confirmations expire after at most five minutes and bind the full session, organization and canonical command. Changed content or another session cannot use them. An exact retry returns the original safe result only while that confirmation remains valid and the session still passes current group/custody/policy checks. After a self-revoking admin-provider change, sign in using the active provider and inspect current state; do not retry with the old session.

## Developer composition

Use `NewBrowserGovernance` only for explicit evaluation sources. Production must use `NewProductionBrowserGovernance` with four separately named production-class sources: current exact administrator grant/group binding, live session custody, current versioned organization policy, and independent approval. The production PostgreSQL workflow additionally requires a separately named production-class provider-test source. Missing, duplicate, typed-nil or wrong-class sources fail construction. No source may derive authority from browser fields, email/display-name matching, stored role text alone, or target content. Each verification sequence is bounded to five seconds and adapters must honor cancellation. Grants are fresh for at most 30 seconds. When approval is required, the workflow independently resolves the approver's exact current group grant; a second name alone is not approval.

Use `postgres.NewProductionAdministratorGrantSource` for managed-local authority and optional external delegation. A nil external resolver supports a managed-local-only deployment but denies every external grant. Use `postgres.NewPostgresManagedBrowserSessionSource` inside `providermanagement.NewProductionBrowserSessionCustody`; add only explicitly selected production `TokenCustody` adapters. Never add an adapter fallback or load a token merely to answer validation.

Use `postgres.NewProductionBrowserPolicySource` and `NewProductionBrowserApprovalSource` for durable reads. Newly provisioned organizations receive exact baseline rows for both planes. Only `ProviderBrowserStore` authoring operations may propose, approve, apply or initialize through `ProviderPolicyHandler`; never insert policy through SQL. Migrations 077-078 append versions and proposal-bound receipts/audit while retaining no application update/delete authority. The current policy authorizes apply; target strength/freshness must already be satisfied; enabling independent approval requires a real second administrator. `NewEvaluationBrowserPolicySource`/approval exist only for the disposable local UI path and cannot enter production composition.

The private policy routes are `/admin/api/identity-provider-change-policy`, `/proposals`, `/proposal-history`, `/approve`, `/apply`, `/withdraw` and `/initialize`; see `openapi/provider-policy.openapi.json`. Proposals live exactly 15 minutes and approvals at most five. “Edit” and “reset” always create a replacement proposal; policy versions are never deleted. Withdrawal is actor-only and append-only. Active results match exact current version/digest; history is newest-first and capped at 64. The UI/API never accepts organization, actor, approval facts or cryptographic posture as browser authority. This policy governs provider changes only; CryptoDB/NIST/organization posture policy remains separate and no OPA/Rego evaluator is installed.

Construct evaluation workflow with `postgres.NewProviderBrowserStore`; production composition must use `NewProductionProviderBrowserStore`, which rejects non-production governance/test sources. Supply an idempotent server-side provider tester that retrieves/finishes a separate verified ceremony and never accepts raw subject/group/assurance facts from this API. Managed-local grant/custody are concrete under C2; policy/approval and external/test adapters remain C3/C4. Then construct `webbff.NewProviderMutationHandler` and its isolated private mux. The handler requires deadline-capable HTTP response controllers and uses bounded read/write/database time. It does not configure network exposure. Public muxes must never mount this route set.

The private, exact-store/tenant transaction scope allows the guarded workflow and existing domain calls to share one serializable transaction. Do not leak its context into independent operations. Store-level provider primitives are not independently sufficient API authorization; all future automation must enforce the same current governance with its own separately authenticated workload authority.

## Operations and limits

Migrations 066/067 persist digest-only confirmations and bounded safe result receipts, not request bodies or browser bearers. Consumption, mutation, receipt and audit commit together or roll back together. There is a hard cap of 64 pending and 4096 retained confirmations per organization; exhaustion fails closed. Production retention/cleanup and deployment rate limits must be qualified before deployment. Do not grant application-role DELETE/TRUNCATE to bypass the limit.

The migration-065 upgrade correction remains governed by ADR 0172. No application data reset is needed. Existing legacy consumed confirmations without a result receipt cannot replay.

## Verification and remaining qualification

`make postgres-test` includes `TestPostgresProviderBrowserMutations`: real TLS/PostgreSQL create/test/enable/rollback, policy/group/custody denial, command/session substitution, expiry, exact replay, failed-proof rollback, reconstruction, concurrency, forced RLS and no stored browser bearers. The new pure governance and transport tests cover policy-driven assurance/approval and malformed/private-origin requests. Sources in these tests are explicitly evaluation-only, not live IdP evidence.

Production qualification must add approved directory/IdP/policy/approval/custody adapters, real test ceremonies, separated released listeners, distributed rate limits, retention, supported browsers, HA/outage/upgrade evidence and independent approval under the [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md).
