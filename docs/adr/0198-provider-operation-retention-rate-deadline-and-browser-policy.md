# ADR 0198: Provider operation retention, rate, deadline and browser policy

## Status

Accepted and implemented as `PQC-043C2B4C5`. Bounded provider-history retention, authenticated distributed ingress admission, production request-deadline wrapping and pinned Chromium/Firefox/WebKit private-admin browser evidence are built and locally exercised through migrations 080-081. Released private/public listeners, native branded-browser enterprise-policy qualification and live identity providers remain unqualified.

## Context

Provider confirmations and test attempts stop new writes at 64 pending or 4,096 retained rows per organization. Policy proposals stop at 64 current actionable records but previously had no total retained cap. Without governed cleanup, a healthy long-lived deployment could eventually deny every new test. Per-process handler concurrency also did not coordinate abusive authenticated traffic across replicas, and hard-coded inner deadlines did not prove one deployment-level deadline covered the complete private provider request. The browser gate exercised only Chromium.

Cleanup must not become an ordinary administrator delete API or erase current policy and audit authority. Rate state must not retain cookies, request bodies or provider output. Browser-engine evidence must not be represented as native Chrome, Edge, Firefox or Safari enterprise qualification.

## Decision

Migration 080 adds a forced-RLS rate-window table keyed by organization, current immutable administrator subject and one of seven fixed provider operation classes. `ProductionProviderIngressAdmission` first authenticates the opaque session through current PostgreSQL provider authority, then uses one fixed-window row update shared by all replicas. Deployment configuration chooses 1-300 requests per 1-60 seconds. Clock reversal, mid-window configuration change, missing authority or database failure closes. Only the current count and safe actor identity persist; no cookie, CSRF value, request body, credential or provider response is stored.

Migration 081 additively clarifies the proposal/withdrawal retention comments after migration 080 was first applied. Migration 080 remains byte-for-byte immutable; no schema or runtime behavior changes in 081.

Add `ProductionProviderBoundary`, a no-listener wrapper around the complete private provider mux. It accepts only a production-class admission source, exact private HTTPS origin/host, known route/method and a 2-30 second deployment timeout. Invalid transport/origin is rejected before spending authenticated quota. Callback HTML/JavaScript remains static and bypasses session admission because cross-site redirects cannot carry Strict cookies; the callback POST is admitted normally. The wrapper places one context and socket read/write deadline around the downstream handler. B4D must mount this wrapper on the private listener; construction alone cannot create private reachability.

Add operator-only `pqcscan-db retain-provider-history`. It requires the administrative DSN, one organization, unique request ID, 1-90 day expired confirmation/test retention, 30-3,650 day expired proposal retention and a 1-1,000 row per-class batch. PostgreSQL server time and a tenant advisory lock determine cutoffs. The restricted application role remains unable to delete or invoke retention. The transaction removes only expired browser confirmations, federated/directory attempt coordination and expired proposals; proposal child receipts may cascade, while current provider policies, minimized provider test facts and immutable audit events remain. One immutable forced-RLS receipt plus safe system audit records exact counts. Exact replay returns that receipt; changed replay fails.

New proposal authoring also closes at 4,096 retained proposals until authorized retention removes eligible history. This converts unbounded growth into visible operational backpressure.

The pinned Playwright 1.60 container now runs the private provider-administration policy/provider/LDAP, inert-field and responsive workflow under Chromium, Firefox and WebKit with no network, one worker, no retries, reduced motion and bounded output. The comprehensive Chromium suite separately retains repeated axe accessibility analysis and deterministic screenshots. The cross-engine gate excludes redundant third-party accessibility/screenshot work; Chromium/Firefox retain a 45-second limit and WebKit receives 90 seconds after repeated container evidence showed higher resource-sensitive action latency. The exact container digest is qualification evidence; engine success is not a claim about every branded browser build, extension, endpoint policy or assistive-technology combination.

No cryptographic algorithm, posture rule or provider credential format changes. No secret, password, token, private key or raw provider response enters the new schemas, receipts, rate rows, logs or browser evidence.

## Consequences and next work

Long-lived deployments have a bounded, audited path out of retained-row exhaustion; replica-local concurrency is supplemented by shared authenticated rate authority; and one outer deadline now covers every known private provider operation when the wrapper is mounted. The browser UI has reproducible three-engine evidence.

`PQC-043C2B4D` must package separate private-administration and public-user listeners, require the production boundary on the private mux and add approved external session/intent custody. `PQC-043C2B4E` must test native supported branded browsers under representative enterprise policies and qualify provider rollover, logout/revocation, outage, HA, load and recovery. Retention schedule automation, alerting and customer-specific legal holds remain deployment operations, not an application delete route.
