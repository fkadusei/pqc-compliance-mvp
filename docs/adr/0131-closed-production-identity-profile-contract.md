# ADR 0131: Closed production identity profile contract

## Status

Accepted and implemented for `PQC-043C2A1` with source 0.62.0. This is a pure contract foundation; no production listener, persistence, identity adapter, bootstrap authority, MFA authenticator or route registration is implemented.

## Decision

`internal/identityprofile` owns schema 1.0.0. Deployment is exactly local evaluation, production user or production admin. Primary identity is evaluation local password or one planned production-managed local/OIDC/SAML-brokered/LDAP/AD profile. MFA and assurance are independent closed values. Evaluation local password is baseline/no-MFA only; production cannot select it. Enhanced requires MFA, high assurance requires WebAuthn or validated upstream AAL2, and upstream AAL2 is limited to OIDC/SAML federation.

Production bootstrap permits only adjacent uninitialized, installer-bootstrap, identity-staged, identity-proven and production-active transitions. Deployment cannot change; identity/MFA/assurance become immutable after staging; exact replay is idempotent; skip/backward/substitution transitions fail. Route classes are derived, never supplied: public production user receives read only when active, production admin receives setup only before activation and admin read/mutation only when active, and evaluation retains the current combined route set.

The strict parser caps input at 8 KiB, rejects unknown/trailing fields and validates before returning. The catalog and route outputs are defensive copies. The contract contains no tenant, role, endpoint, network, password, token, secret or provider metadata.

## Consequences

Later listeners, persistence and adapters have one fail-closed authority vocabulary and cannot invent mixed profiles or public admin routes. This does not activate any production behavior. The next slice is the separately versioned production-managed local identity lifecycle.
