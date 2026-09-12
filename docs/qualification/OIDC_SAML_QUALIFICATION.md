# OIDC and SAML enterprise identity qualification

## Status and scope

This runbook is the forward contract for later administrator/user provider qualification, not installation. ADR 0164 requires managed-local private administration to be active before an OIDC/SAML candidate is created. ADRs 0161/0163 supply strict disposable OIDC and isolated SAML proof paths; their two-subject proof is optional recovery/conformance evidence rather than a universal enablement requirement. Durable candidate/test/policy/atomic enablement, private browser workflow and the universal deployment runtime-capability gate are built/local through ADR 0190. Production runtime/governance sources, broker/client authentication, signed metadata rollover, durable token custody, separated listeners/gateway, provider refresh/logout, HA/recovery, deployable artifact and live IdP evidence remain absent. This runbook cannot be cited as production identity evidence.

Follow the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and use the [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Required design before execution

- OIDC Authorization Code with PKCE for interactive clients; no implicit flow.
- SAML 2.0 federation through a reviewed service-provider boundary, normally converted into the platform's short-lived application session rather than accepted by every service.
- Exact issuer/entity ID, audience, redirect/ACS URLs, signed metadata/configuration and approved algorithms.
- Organization membership and platform roles derived from authenticated server-side governance mappings, never mutable client claims alone.
- Short-lived sessions, secure cookie/token handling, CSRF protection, logout/revocation, MFA/conditional-access compatibility and emergency administrator procedure.
- Separation between human identity and workload mTLS identity.
- One current private administrator authorization plus one exact successful test identity by default; extra approval or a second test subject only when organization policy requires it.
- Atomic enablement/cutover that never accepts bootstrap authority, creates no authority from the test login and changes binding/routes/session revocation/audit all-or-none.
- Exact fresh schema-1.1 deployment runtime capability before activation or external restoration; browser/provider/test data cannot supply it and status cannot substitute for it.
- IdP signing-key/certificate rollover, metadata refresh and rollback without permissive fallback.
- Immutable, privacy-bounded audit for login, denial, role/organization changes and privileged actions.

## Qualification matrix

Qualify every IdP/protocol/profile separately, including IdP product/tenant, OIDC discovery/JWKS or SAML metadata version, claim mapping, MFA policy, session lifetime, supported browser/client and deployment domain.

## Positive tests

- correct organization user, MFA/conditional access and least-privilege role;
- organization administrator and read-only/auditor role separation;
- OIDC authorization-code/PKCE validation, state/nonce and exact redirect behavior;
- SAML signed response/assertion, exact audience/recipient/InResponseTo and single-use behavior;
- session renewal, logout, administrator disablement and IdP-initiated revocation as supported;
- approved signing-key/certificate rollover with bounded overlap and audit correlation.

## Mandatory denial tests

- wrong issuer/entity, audience, tenant, organization, redirect/recipient, client or ACS;
- unsigned, invalidly signed, expired, not-yet-valid, replayed or duplicate assertion/code/token;
- algorithm downgrade, `none`, unexpected key/type, stale JWKS/metadata and attacker-controlled discovery URLs;
- PKCE/state/nonce/CSRF failure, open redirect, session fixation and token substitution;
- role/group/owner claim escalation, cross-tenant account collision and email-domain inference;
- disabled user, removed group, expired session, revoked key/certificate and unavailable IdP;
- workload certificate or provider event used as a human session, and human token used as workload authority.

All failures must use generic external errors while retaining bounded internal reason codes and immutable audit correlation.

## Availability, privacy and recovery

- Exercise IdP/JWKS/metadata outage, latency, DNS/TLS failure, rate limiting and recovery. Existing sessions follow explicit policy; new uncertain identity never gains access.
- Rotate issuer keys/certificates and client secrets or private-key credentials using an approved custody adapter. Do not place them in source, shell history or logs.
- Test break-glass access with two-person approval, restricted scope, short expiry and mandatory post-event review.
- Verify data minimization, retention, subject identifier stability, deletion requirements and regional/privacy obligations.
- Perform IdP configuration export/restore, application rollback and disaster-recovery exercises.

## Pass criteria

Qualification passes only after an approved production identity/custody implementation exists and protocol conformance, tenant/role isolation, replay/downgrade denial, lifecycle, recovery, privacy and audit tests pass for the exact IdP profile. The evaluation adapter, documentation, mocks or an IdP login page alone do not qualify OIDC or SAML support.
