# ADR 0158: Production identity defaults and IdP-owned assurance

## Status

Accepted and implemented as a contract correction for `PQC-043C2A1B` with source 0.89.0 and production identity profile schema 1.1.0. The closed contract and cloud-free tests are built. Ordinary managed-local user provisioning/browser login, external adapters, SCIM, separate production listeners and live provider qualification remain planned.

## Decision

One explicitly configured primary provider remains active per access plane. The user and administration planes may select different providers, while multiple upstream choices belong behind one governed broker. Managed-local, OIDC, SAML 2.0-brokered, direct LDAP and direct Active Directory remain approved modular provider families for both planes. Managed-local is a real password-only baseline production profile, not an evaluation fallback; it ships no default account/password and cannot silently reactivate after a plane migrates to another provider.

The accepted lifecycle defaults are: no public self-registration; local accounts are created by authorized administrators on the private plane and establish/reset passwords through one-use protected capability flows; external users may be created just in time only after exact configured-provider authentication plus governed group/role mapping; future SCIM remains optional; emails/display names/usernames never link identities automatically; and provider migration stages/proves/activates the new provider, revokes prior sessions and disables the old login route without outage fallback.

MFA execution belongs exclusively to the configured IdP or broker. PQCScan stores no MFA authenticator, seed, recovery code or enrollment material. It requests and validates provider assurance/freshness, then applies its own session, role, scope and operation policy. Schema 1.1.0 exposes only `none`, `identity_provider_mfa_v1` and `identity_provider_phishing_resistant_v1`. Enhanced assurance requires the provider-MFA profile; high assurance requires the phishing-resistant provider profile. These asserted profiles are valid only for OIDC or SAML-brokered federation. Managed-local and direct LDAP/AD are baseline-only; organizations requiring MFA over those directories must use an assurance-capable IdP/broker.

Schema 1.0.0 advertised unimplemented PQCScan-owned WebAuthn/TOTP and is deliberately rejected rather than silently reinterpreted. No production-qualified or persisted external-provider state uses that schema, so operators must rewrite any evaluation configuration explicitly to 1.1.0. This closes downgrade and ambiguous legacy behavior.

The public user and private administration planes retain separate deployment profiles. Production must use separate origins/listeners and preferably separate processes/workloads; the public process registers no administrator handlers. Because cookies are not port-isolated, future packaging must also separate cookie names, audiences and key/revocation domains. The combined loopback listener remains evaluation-only.

No new cryptographic algorithm is introduced by this decision.

## Consequences

PQCScan can be tested and operated without an external IdP while preserving a clear lower-assurance label. Federated MFA remains an assertion-validation problem rather than a new authenticator subsystem. The next executable slice is governed ordinary managed-local user provisioning, activation/reset and public-plane login; external OIDC proof production follows without changing these defaults.
