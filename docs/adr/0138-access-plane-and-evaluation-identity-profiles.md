# ADR 0138: Access-plane and evaluation identity profiles

## Status

Accepted and implemented for `PQC-043C2A1A` with source 0.69.0. The access-plane binding and explicit evaluation-profile contracts are built/cloud-free tested. Provider adapters and qualification harnesses remain tracked separately.

## Decision

Deployment environment and identity provider are independent axes. Controlled development, evaluation and CI environments may explicitly run managed local, OIDC, SAML 2.0-brokered, LDAP, Active Directory, WebAuthn, TOTP and validated upstream AAL2 profiles. Running a production-profile contract against disposable infrastructure is also permitted and is required for production-behavior qualification. Neither case creates a production-qualified claim.

Production binds at most one primary application-facing provider to each access plane. `ADMINISTRATION` requires `production_admin`; `USER` requires `production_user`. The two planes may use different providers and assurance policies. A user may choose among multiple upstream methods behind the one configured broker/IdP, but PQCScan does not expose multiple directly selectable primary providers on one plane. Evaluation contracts are prohibited from a production plane-binding set.

`DeploymentBindings` is a strict bounded canonical list of one or two uniquely named planes. It rejects duplicate planes, browser-selected/unknown planes, profile/plane mismatch, evaluation insertion and noncanonical ordering. The parser rejects unknown/trailing/oversized input and returns a defensive copy.

No provider outage changes the selected binding. Local password, OIDC, SAML, LDAP/AD and MFA adapters remain separate implementations and qualification targets; this contract does not mix, link or fall back between them.

## Consequences

Future private BFF composition under `PQC-043C2A2C2` can bind one provider per route plane while test harnesses exercise every supported technology explicitly. Direct multi-provider choice on one plane would require a new account-linking, assurance, subject-namespace and downgrade ADR; it is not implied by this decision.
