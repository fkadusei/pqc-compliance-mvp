# ADR 0129: Optional production identity and assurance profiles

## Status

Accepted. Closed identity/MFA/assurance selection and compatibility are implemented by `PQC-043C2A1`; no production-managed local, LDAP/AD, SAML or MFA adapter is implemented.

## Decision

Exactly one primary production identity profile is selected: `local_managed_v1`, `oidc_v1`, `saml_brokered_v1`, `ldap_v1` or `active_directory_v1`. External infrastructure is optional. MFA is independently selected as `none`, `webauthn_v1`, `totp_v1` or `identity_provider_aal2_v1`. Assurance policy is separately `baseline`, `enhanced` or `high_assurance`.

Password-only `local_managed_v1` is permitted under baseline with explicit lower-assurance/non-phishing-resistant status; it is a new production contract, not the evaluation adapter. Customer policy may require MFA or stronger identity without making those dependencies universally mandatory. Missing assurance cannot affect cryptographic posture. Configured profile outage never falls back.

## Consequences

Small, isolated and air-gapped organizations can use the product while regulated customers enforce stronger controls. Every adapter, migration and assurance claim requires independent implementation and qualification.
