# ADR 0197: Production provider-test resolver and ceremony admission

## Status

Accepted and implemented as `PQC-043C2B4C4`. The provider-neutral production resolver, OIDC/SAML-brokered and LDAP ceremony admission, private handler constructors and cloud-free adversarial tests are built. Deployment-specific trust/client/callback/credential sources, separated listeners, HA and live-provider qualification remain unqualified.

## Context

The guarded browser workflow already persisted current administrator authorization, one-use confirmations, exclusive provider-test claims and atomic minimized proof completion. Its redirect and directory coordinators nevertheless admitted evaluation resolvers only. A future deployment could not prove that one exact production source had resolved the current candidate's trust, client, callback and credential-custody authority. Merely matching an issuer or client identifier would not close callback, reference, source-class or candidate-version substitution.

Production provider testing must remain distinct from production sign-in. A successful test demonstrates one exact authentication ceremony and group/assurance projection. It grants no user or administrator session, does not activate a provider and cannot become cryptographic posture authority.

## Decision

Add `internal/providertestsource` as the production provider-test resolution boundary. It constructs a secret-free binding from the current forced-RLS candidate: organization, provider/version, SHA3-384 configuration digest, access plane, profile, authority, relying party, callback, public-trust reference, credential reference, explicit public-PKCE versus custody-reference mode and canonical server time. Browser or provider callback data cannot supply any binding field.

The resolver selects only a deployment-configured OIDC, SAML-brokered or LDAP source. Every source has a unique production-class descriptor. It must return the identical binding, a maximum-thirty-second resolution authority and an exact production authenticator. The resolver rechecks source identity on every call, honors a five-second deadline and validates provider name, protocol, issuer, client or complete directory configuration. Missing, evaluation, typed-nil, changed, expired, cross-profile or substituted results fail closed with minimized errors. Direct `Tester.TestProvider` use is denied so interactive tests cannot bypass durable claim and confirmation handling.

The redirect and directory test coordinators gain explicit evaluation and production constructors. Production requires a resolver that is also the admitted `BrowserProviderTestSource` with the same descriptor. The exact deployment mode then reaches candidate verification. One durable claim still precedes provider access; an uncertain exchange remains terminal; only an already verified minimized proof may retry persistence. Pending callback/proof material remains bounded and memory-only. Process loss fails closed and never reopens the durable claim.

Add production-only private handler constructors. They register no listener and cannot make an endpoint private; the later deployment profile must provide the private administration listener/gateway. The evaluation redirect path remains loopback-only. Both handler families reject a flow whose deployment mode does not match their constructor.

No database migration, browser/transmitted schema, posture rule or new cryptographic algorithm is introduced. Trust and credential bodies remain behind deployment-owned source implementations. The resolution binding, proof, browser response, persistence and audit contain no password, token, client secret, private key, trust body or raw provider response.

## Consequences and next work

PQCScan now has one replaceable, provider-neutral production test boundary for OIDC, SAML 2.0 brokered to OIDC and LDAP. A deployment can add Vault, cloud secret manager, HSM-backed client authentication, system trust or site-specific callback sources without changing browser or domain contracts. Missing source support never selects an evaluation adapter or another provider.

This is built cloud-free admission, not a production-qualified identity provider. `PQC-043C2B4C5` must add governed retention, distributed ingress limits, deployed deadline behavior and supported-browser evidence. `PQC-043C2B4D` must package separated public/private listeners plus approved external token and intent custody. `PQC-043C2B4E` must qualify metadata/key rollover, logout/revocation, outage, HA, load and recovery against each approved live provider and deployment profile.
