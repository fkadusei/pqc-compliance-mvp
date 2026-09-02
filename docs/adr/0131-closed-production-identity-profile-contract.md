# ADR 0131: Closed production identity profile contract

## Status

Accepted and implemented for `PQC-043C2A1` with source 0.62.0 and tightened by ADR 0164 in source 0.93.1. This is a pure contract foundation; the managed-local bootstrap/activation implementation exists separately. No production external-provider listener or later provider-lifecycle mutation is implemented.

## Decision

`internal/identityprofile` owns schema 1.0.0. Deployment is exactly local evaluation, production user or production admin. Primary identity is evaluation local password or one planned production-managed local/OIDC/SAML-brokered/LDAP/AD profile. MFA and assurance are independent closed values. Evaluation local password is baseline/no-MFA only; production cannot select it. Enhanced requires MFA, high assurance requires WebAuthn or validated upstream AAL2, and upstream AAL2 is limited to OIDC/SAML federation.

Production bootstrap permits only adjacent uninitialized, installer-bootstrap, identity-staged, identity-proven and production-active transitions on the administration plane. ADR 0164 restricts staging/proof to managed-local baseline/no-MFA; the public user plane and external providers do not participate in installation. Deployment cannot change; exact replay is idempotent; skip/backward/substitution transitions fail. Route classes are derived, never supplied: public production user receives read only when active, production admin receives setup only before managed-local activation and admin read/mutation only when active, and evaluation retains the current combined route set. Later provider candidates use a separate lifecycle and do not reopen these transitions.

The strict parser caps input at 8 KiB, rejects unknown/trailing fields and validates before returning. The catalog and route outputs are defensive copies. The contract contains no tenant, role, endpoint, network, password, token, secret or provider metadata.

## Consequences

Later listeners, persistence and adapters have one fail-closed active-profile vocabulary and cannot invent mixed profiles or public admin routes. `ValidateProductionProviderProfile` checks a later provider combination without granting bootstrap or route authority. External provider enablement remains a separate domain lifecycle under ADR 0164.
