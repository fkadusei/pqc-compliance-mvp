# Private provider-change workflow

ADR 0178 adds the evaluation [Test Provider API](openapi/provider-test.openapi.json), coordinator and Strict-cookie callback bridge. The trusted coordinator passes verified facts to `CompleteProviderTestAttempt`; browsers never call that internal proof API. Migration 070 requires the test record, completion marker and B3D2 confirmation receipt to commit together. Existing endpoint composition is still separate from the manual launcher; the next slice joins real OIDC, browser/static UI and PostgreSQL for full-flow qualification.

## Capability and audience

B3D2 provides a guarded Go API/workflow for administrators, developers and operators. It is locally exercised using real TLS and PostgreSQL with evaluation-only group, custody, policy and test-ceremony sources. ADRs 0190/0191 add runtime admission and non-authoritative private status. ADR 0192 now prevents evaluation/production governance-source mixing and independently revalidates required approvers. It opens no production listener. Concrete production sources and listener qualification remain B4C2-E.

## What an administrator will do

The B3D3 preview now implements step 1 through a structured two-stage review/create form. It generates the request ID, holds the confirmation only in adapter memory and creates DRAFT. It offers no credential-body input. Steps 2–4 remain unfinished UI work.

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

Construct evaluation workflow with `postgres.NewProviderBrowserStore`; production composition must use `NewProductionProviderBrowserStore`, which rejects non-production governance. Supply an idempotent server-side provider tester that retrieves/finishes a separate verified ceremony and never accepts raw subject/group/assurance facts from this API. Concrete production sources/test admission remain C2-C4. Then construct `webbff.NewProviderMutationHandler` and its isolated private mux. The handler requires deadline-capable HTTP response controllers and uses bounded read/write/database time. It does not configure network exposure. Public muxes must never mount this route set.

The private, exact-store/tenant transaction scope allows the guarded workflow and existing domain calls to share one serializable transaction. Do not leak its context into independent operations. Store-level provider primitives are not independently sufficient API authorization; all future automation must enforce the same current governance with its own separately authenticated workload authority.

## Operations and limits

Migrations 066/067 persist digest-only confirmations and bounded safe result receipts, not request bodies or browser bearers. Consumption, mutation, receipt and audit commit together or roll back together. There is a hard cap of 64 pending and 4096 retained confirmations per organization; exhaustion fails closed. Production retention/cleanup and deployment rate limits must be qualified before deployment. Do not grant application-role DELETE/TRUNCATE to bypass the limit.

The migration-065 upgrade correction remains governed by ADR 0172. No application data reset is needed. Existing legacy consumed confirmations without a result receipt cannot replay.

## Verification and remaining qualification

`make postgres-test` includes `TestPostgresProviderBrowserMutations`: real TLS/PostgreSQL create/test/enable/rollback, policy/group/custody denial, command/session substitution, expiry, exact replay, failed-proof rollback, reconstruction, concurrency, forced RLS and no stored browser bearers. The new pure governance and transport tests cover policy-driven assurance/approval and malformed/private-origin requests. Sources in these tests are explicitly evaluation-only, not live IdP evidence.

Production qualification must add approved directory/IdP/policy/approval/custody adapters, real test ceremonies, separated released listeners, distributed rate limits, retention, supported browsers, HA/outage/upgrade evidence and independent approval under the [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md).
