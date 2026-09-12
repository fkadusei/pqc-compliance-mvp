# ADR 0190: Universal external-provider runtime capability gate

## Status

Accepted, built and exercised through cloud-free unit tests and disposable PostgreSQL for `PQC-043C2B4A`. This is a deployment-authority gate, not a production runtime source, listener, session issuer or live-provider qualification.

It is not a production source. The current source implementation used by integration tests is evaluation metadata only.

## Context

ADR 0185 required an exact fresh deployment capability before LDAP activation because a successful identity test does not prove that a compatible login/session runtime is installed. OIDC and SAML cutovers still relied on their successful provider test alone. That asymmetry could atomically switch a user or administration plane to a provider whose corresponding runtime was absent, creating a secure but operationally unrecoverable lockout. External-to-external rollback could likewise reactivate a retained provider after its runtime had been removed.

Browser state, candidate configuration, provider responses and stored test proof cannot attest deployed code. Managed-local must not become an outage fallback. The capability is deployment-owned metadata and must remain exact, short-lived, profile-specific and independently validated inside the same transaction that changes the route.

## Decision

Supersede runtime-capability schema 1.0.0 with internal schema 1.1.0. Version 1.1 supports exactly:

- `oidc_v1` with `oidc-login-session-v1`;
- `saml_brokered_v1` with `saml-brokered-login-session-v1`; and
- `ldap_v1` with `directory-login-session-v1`.

Managed-local, Active Directory, unknown profiles, schema 1.0.0 and cross-profile runtime labels fail closed. A capability remains bound to one deployment source ID, organization, provider ID/version, SHA3-384 configuration digest, access plane, identity profile, observation time and expiry of at most five minutes. Algorithms remain product-selected and unchanged.

Add `RuntimeProfileForIdentityProfile` and `ResolveRuntimeCapability`. Resolution accepts only a deployment-supplied `RuntimeCapabilitySource`, defensively copies the candidate, enforces a five-second context, hides source errors and validates the exact result. A cancelled request never reaches the source. Production implementations must honor cancellation; this helper does not add a goroutine that could leak when a broken source ignores context.

Change PostgreSQL enablement so every external candidate requires this capability before any candidate, binding, session, receipt or audit mutation. `postgres.New` therefore denies OIDC, SAML and LDAP activation; only explicit `NewWithProviderRuntimeCapabilities` construction can authorize a cutover. Exact transition receipt replay runs before resolution and does not revisit deployment authority or execute the transition again.

When rollback would restore an external provider, load and lock the exact disabled prior candidate and require its current capability before disabling the active provider. Rollback to the installed managed-local baseline retains the existing installation authority and does not introduce an external runtime source or fallback. Successful enablement and external restoration record only validated source ID, runtime profile and observation time in immutable safe audit details; no token, cookie, credential, endpoint body or capability bearer exists.

Evaluation integration tests use an explicit in-process metadata fixture. It is not selectable by configuration and contains no authentication or provider secret. Tests prove no-source and substituted-source denial, no partial route change, OIDC capability, OIDC-to-SAML capability, SAML-to-OIDC explicit rollback, exact profile order, and replay without re-resolution.

## Consequences and next work

No external provider can now become active solely because its identity test passed. A deployment that has not installed the exact runtime remains on its current provider, and a missing rollback runtime cannot silently restore an unusable route.

This slice intentionally does not tell the administrator whether the capability is present. `PQC-043C2B4B` must add a minimized authenticated private status projection and make the UI use it; status is informational and cannot itself authorize cutover. Later B4 slices must provide approved production grant/session/policy/provider-test sources, credential and intent custody, separated public/private listeners, metadata/key rollover, logout/revocation, HA/load/recovery and retained live-provider evidence. Provider failure never selects another profile.
