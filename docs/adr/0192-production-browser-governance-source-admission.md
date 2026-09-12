# ADR 0192: Production browser-governance source admission

## Status

Accepted and implemented as `PQC-043C2B4C1`. The source-admission and independent-approver validation contracts are built and cloud-free tested. No concrete production grant, custody, policy, approval or provider-test adapter is supplied, and no listener or live provider is qualified.

## Context

The guarded provider workflow already requires current administrator grant, live browser-session custody and organization change policy. Local tests used one object as all three sources, and policy and approval shared one interface. Nothing in construction prevented an evaluation adapter from entering a future production composition. An approval record proved that the approver name differed from the actor, but did not independently prove that the approver still held the exact current administrator grant.

B4C also includes concrete grant/custody/policy/test adapters, retention, ingress limits and browser qualification. Those are distinct trust boundaries and are decomposed into reviewable C1-C5 slices.

## Decision

Every browser-governance source and browser provider-test source now returns a validated `webaccess.AdapterDescriptor`. Split approval lookup from `BrowserPolicySource` into its own `BrowserApprovalSource`.

`NewBrowserGovernance` is the explicit evaluation constructor and accepts only evaluation-class source descriptors. `NewProductionBrowserGovernance` accepts only production-class descriptors and requires four distinct source names for administrator grants, session custody, change policy and approval. The matching production PostgreSQL workflow also requires a fifth non-colliding production-class provider-test identity. Missing, typed-nil, malformed, evaluation or duplicate identities fail construction. Source names are deployment metadata, never browser-selected.

Add a maximum-five-second context around each governance verification sequence. Sources must honor cancellation; no goroutine is created to hide an adapter that ignores context. Existing outer request/database deadlines remain independent bounds.

When policy requires approval, validate the approval's tenant, actor, distinct approver, exact command digest, exact current policy digest and maximum-five-minute lifetime. Then resolve the exact required administrator group again and independently obtain a fresh maximum-thirty-second grant for the approver under the actor's current provider. The approver must still be active in that exact group. A different display name, stale record or self-approval cannot satisfy policy.

Add `NewProductionProviderBrowserStore`. The PostgreSQL browser workflow now requires the governance deployment mode to match its constructor. Evaluation governance cannot enter production composition, and production governance cannot be silently selected by the evaluation path.

No new cryptographic algorithm, transmitted schema, stored table or migration is introduced. Existing SHA3-384 command/policy digests and opaque session correlations remain unchanged.

## Consequences and next work

Production and evaluation governance sources can no longer be mixed accidentally at the composition boundary, and policy-required approval now proves two currently authorized subjects rather than two strings.

`PQC-043C2B4C2` must implement the concrete current-administrator grant source and no-fallback browser-session custody router. C3 adds durable organization policy and approval sources. C4 adds production provider-test resolver and ceremony adapters behind the admitted identity. C5 adds confirmation cleanup, distributed rate limits and supported-browser qualification. B4D then packages separated listeners and approved token/intent custody.
