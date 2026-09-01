# Authentication configuration

- **Audience:** identity architects, PQCScan administrators, security engineers, and installers
- **Applies to:** source `0.93.0`
- **Status:** Managed-local, disposable OIDC and isolated evaluation SAML-broker foundations are built; production external providers remain unqualified as stated below
- **Last reviewed:** 2026-09-01

## Authentication model

PQCScan supports independent user and private-administration access planes. Each plane selects exactly one primary authentication profile. The two planes may select different profiles. A configured provider never falls back automatically to another provider or to a local password if it becomes unavailable.

Authentication proves identity. PQCScan separately derives organization, application role, resource scope, session validity, operation authority, and audit attribution from governed state.

## Provider matrix

| Profile | PQCScan role | Current status | Important boundary |
|---|---|---|---|
| Production-managed local username/password | Credential verifier and session authority | Core lifecycle and no-listener browser composition built and locally exercised; production packaging/qualification remains | No default account, no public self-registration, baseline assurance only |
| OpenID Connect 1.0 authorization code + PKCE | OIDC Relying Party/OAuth client | Evaluation OIDC and federated proof locally exercised; durable production proof/activation and live IdP qualification planned | Exact issuer, client, JWKS, subject, group, audience, nonce, ACR/AMR, and freshness |
| SAML 2.0 through approved OIDC broker | OIDC-facing client to an isolated broker; broker is the SAML 2.0 Service Provider | Evaluation broker/proof baseline built and locally exercised; production packaging/custody/live IdP planned | SAML 1.x and IdP-initiated assertions unsupported in the baseline; SAML remains outside browser/control-plane services |
| LDAP | Confidential directory client | Planned | Exact TLS trust/name, escaped lookup, stable entry identifier; baseline assurance only |
| Active Directory | Confidential LDAP-compatible directory client | Planned | Stable object GUID/SID, exact group mapping, no NTLM fallback; baseline assurance only |

The authoritative design and current implementation mapping are in [Production identity and privileged access](../PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md).

## MFA and assurance

MFA is optional unless the organization selects a policy that requires enhanced or high assurance. For OIDC or SAML-brokered access, the IdP or broker performs MFA. PQCScan validates governed assurance and authentication freshness from exact claims; it does not store TOTP seeds, WebAuthn credentials, recovery codes, or other MFA authenticators.

Direct LDAP, Active Directory, and password-only profiles provide baseline assurance because bind or password success does not carry a standardized upstream MFA assertion. Organizations that require MFA should place those directories behind an assurance-capable OIDC or SAML 2.0 broker.

## Safe configuration workflow

Use this workflow for every provider:

1. **Choose the access plane.** User and administration planes are configured independently.
2. **Stage one provider.** Record the exact profile, provider name, protocol, endpoints, public trust, client identifier, immutable configuration version, and stable group mapping.
3. **Reference secrets.** Keep client secrets and bind credentials in approved deployment custody. Browser settings and generic configuration must contain references only.
4. **Test validation.** Prove exact issuer or directory identity, TLS trust, subject, group, assurance, freshness, denial behavior, and audit attribution in a controlled environment.
5. **Stage administrator authority.** Map one exact governed administrator group. Email, username, domain, display name, wildcard, and regex matches cannot grant authority.
6. **Activate atomically.** Production activation must consume bootstrap authority and enable the exact staged version all-or-nothing.
7. **Verify failure behavior.** Provider outage, changed keys, stale assertions, revoked users, wrong groups, and wrong tenants must fail closed without fallback.
8. **Retain evidence.** Use the relevant [identity qualification runbook](../qualification/OIDC_SAML_QUALIFICATION.md) or [LDAP/AD qualification runbook](../qualification/LDAP_ACTIVE_DIRECTORY.md).

## OIDC configuration requirements

The current OIDC contract requires HTTPS discovery, authorization and token endpoints; exact issuer and client ID; authorization code flow with PKCE S256; nonce, audience, expiry, signature, and optional `at_hash` validation; an asymmetric algorithm allowlist; bounded no-redirect provider transport; immutable subject identity; one configured stable group claim; exact ACR/required AMR; and maximum authentication age.

Production must provide approved client authentication and token custody, durable intent/proof/session state, trusted gateway handling, rotation/revocation operations, and live-provider qualification. Use [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) as the protocol reference; PQCScan’s stricter application contract remains authoritative for this product.

## SAML 2.0 configuration requirements

The preferred architecture puts SAML complexity in an approved broker:

```text
enterprise SAML 2.0 IdP -> approved broker/SP -> pinned OIDC -> PQCScan
```

The evaluation broker validates signed SAML 2.0 responses and emits the same exact federated facts expected by PQCScan through a one-use OIDC-facing broker-code contract. It pins one IdP entity, SP entity, ACS URL, public signing certificate, persistent NameID, group and AMR attributes; rejects IdP initiation, unsigned/SHA-1/duplicate/replayed/malformed assertions, wrong audience/recipient/response correlation and group/assurance substitution; and retains no raw assertion or bearer body. This avoids embedding a second browser-session protocol parser in every PQCScan service while preserving modular provider choice.

Source 0.93.0 does not provide a deployable broker listener, metadata fetch/rollover, OIDC authorization/token server, durable code/proof persistence, application sessions/logout or live enterprise IdP qualification. Those remain `PQC-043C2B3/B4`. Production configuration instructions will be added only with the production adapter and exact qualification evidence.

See the [OASIS SAML 2.0 standard](https://docs.oasis-open.org/security/saml/v2.0/) and [qualification plan](../qualification/OIDC_SAML_QUALIFICATION.md).

## LDAP and Active Directory requirements

Direct directory authentication must use confidential authenticated transport with exact CA and server-name validation, bounded escaped searches, empty-password denial, referral denial unless separately reviewed, stable immutable directory identifiers, exact group mappings, throttling, generic errors, and protected bind-credential references. Email and display name are profile attributes, not identity keys.

The planned adapter is modular and provider-neutral. No direct LDAP or Active Directory runtime is built in source 0.93.0. See [LDAP protocol RFC 4511](https://www.rfc-editor.org/rfc/rfc4511) and the [LDAP/Active Directory qualification plan](../qualification/LDAP_ACTIVE_DIRECTORY.md).

## Account linking and migration

PQCScan prohibits automatic linking by email, username, or display name because those values are mutable and may be reassigned. External identities bind to the exact configured provider plus immutable issuer subject. Migration to another provider is a governed stage, prove, activate, and revoke operation; an outage never triggers migration or fallback.

## Common failure checks

- Confirm the configured access plane and profile; mixed profiles are rejected.
- Confirm browser origin, callback URI, cookie audience, and TLS trust.
- Confirm issuer, client ID, provider configuration digest/version, subject, and exact group identifier.
- Confirm ACR, AMR, and authentication age when assurance is required.
- Confirm the provider is not an evaluation adapter in production composition.
- Confirm time synchronization before diagnosing expiry or freshness failures.
- Review safe audit codes; do not log tokens, assertions, passwords, client secrets, or bind credentials.

Generic authentication failures are intentional at the browser boundary. Use protected server-side audit correlation rather than returning provider details to the user.
