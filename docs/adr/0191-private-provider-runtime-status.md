# ADR 0191: Private provider runtime-capability status

## Status

Accepted and implemented for `PQC-043C2B4B`. The status projection is built and locally exercised with evaluation metadata. It is not activation authority, a production runtime source, a released listener or live-provider qualification.

## Context

ADR 0190 requires exact deployment-owned runtime capability before OIDC, SAML-brokered or LDAP enablement and before restoring an external provider. That check correctly fails closed, but the administrator UI could not distinguish a missing runtime from another rejected transition. Blind retries are poor operations practice and could encourage unsafe attempts to weaken provider or policy controls.

The browser is untrusted, deployment topology is sensitive, and a status observed before a transition can become stale. Therefore a UI status must neither expose the underlying capability nor be accepted later as cutover authority.

## Decision

Add a minimized schema-1.0 runtime status containing only organization, provider ID/version, access plane, identity profile, product-selected runtime profile, `AVAILABLE` or `UNAVAILABLE`, and a server check time. An available response also includes bounded observation and validity times. It excludes source identity, configuration digest, endpoints, raw errors, credentials, tokens and configuration authority. All fields are validated against the exact current candidate.

Expose the status only through the session-authenticated, direct-private, same-origin provider BFF at `/admin/api/identity-provider-runtime/{provider_id}`. The PostgreSQL adapter repeats current administrator authorization, reloads the exact candidate under forced RLS and rejects version, tenant, plane, profile or digest substitution before consulting the deployment source. No status row is persisted and no audit event is emitted for ordinary reads.

Missing, failing, stale or malformed deployment authority produces the same minimized `UNAVAILABLE` status. Request cancellation fails the request. The API returns no source error or topology detail.

The React administration client strictly validates the status against its selected candidate. It keeps enablement disabled while status is loading, malformed, unavailable or unreachable. External rollback is also disabled unless the exact previous candidate reports available; rollback to the installed managed-local baseline retains installed authority. The UI labels fixture data as synthetic.

Status is never cached or passed into an enable/rollback command. The serializable transition independently resolves a new schema-1.1 capability through ADR 0190, so a displayed `AVAILABLE` result cannot authorize cutover and a race closes safely.

## Consequences and next work

Administrators can now see whether deployment runtime is the reason a tested provider cannot be enabled, without learning secrets or internal source errors. OIDC, SAML-brokered and LDAP use the same contract.

`PQC-043C2B4C` must replace evaluation browser-governance and provider-test fixtures with approved administrator grant, browser session custody, organization policy/approval and idempotent test sources. `PQC-043C2B4D` must package separated public/private listeners and approved session/token/intent custody. Live provider and deployment qualification remains B4E.
