# Authentication configuration

Production session-token custody now has a built lifecycle (ADR 0201), but no external provider is enabled automatically. After OIDC/SAML verification, PQCScan can keep access/refresh token bodies outside the browser and PostgreSQL, bind their opaque reference to the exact active session before issuing cookies, and revoke/rotate/expire them without provider fallback. The deployment must still supply and qualify one concrete production `SessionTokenMaterialCustody` for each plane. The UI may select only a governed provider candidate; it never selects custody, keys, algorithms or storage endpoints. A custody outage denies and revokes the affected session rather than choosing managed-local.

Production OIDC/SAML intent persistence now has a built scoped lifecycle (ADR 0200), but it is not enabled by migrations alone. The deployment must provide one approved production custody adapter for nonce and PKCE-verifier material. PQCScan stores only tenant/plane/origin/provider-bound digests, PKCE challenge, safe timestamps/state and an opaque reference in PostgreSQL. A restart or another replica can complete an exact login after the adapter is composed; replay or a wrong browser binding cannot. Do not paste nonce, verifier, code, assertion or token bodies into the administration UI or configuration. Until D4 qualifies a concrete adapter and supervisor, external production login remains unavailable rather than falling back.

- **Audience:** identity architects, PQCScan administrators, security engineers, and installers
- **Applies to:** source `0.100.0`
- **Status:** Managed-local, OIDC/SAML evaluation, provider administration, direct-directory foundations, production-class provider tests and bounded provider operations are built; deployment-specific external providers/listeners remain unqualified
- **Last reviewed:** 2026-09-13

## Authentication model

PQCScan supports independent user and private-administration access planes. Each plane selects exactly one primary authentication profile. The two planes may select different profiles. A configured provider never falls back automatically to another provider or to a local password if it becomes unavailable.

Authentication proves identity. PQCScan separately derives organization, application role, resource scope, session validity, operation authority, and audit attribution from governed state.

Installation requires no external identity provider. Private installation bootstrap establishes production-managed local administration only. After setup closes, a current private administrator may add OIDC, SAML 2.0, LDAP or Active Directory for either plane. Managed-local remains active until an explicit tested provider cutover.

## Provider matrix

| Profile | PQCScan role | Current status | Important boundary |
|---|---|---|---|
| Production-managed local username/password | Credential verifier and session authority | Core lifecycle and no-listener browser composition built and locally exercised; production packaging/qualification remains | No default account, no public self-registration, baseline assurance only |
| OpenID Connect 1.0 authorization code + PKCE | OIDC Relying Party/OAuth client | Evaluation OIDC and federated proof locally exercised; durable production proof/activation and live IdP qualification planned | Exact issuer, client, JWKS, subject, group, audience, nonce, ACR/AMR, and freshness |
| SAML 2.0 through approved OIDC broker | OIDC-facing client to an isolated broker; broker is the SAML 2.0 Service Provider | Evaluation broker/proof baseline built and locally exercised; production packaging/custody/live IdP planned | SAML 1.x and IdP-initiated assertions unsupported in the baseline; SAML remains outside browser/control-plane services |
| LDAP | Confidential directory client | Wire, candidate/test, capability-gated route and separate user/private-admin login/session foundations locally qualified for evaluation; production composition planned | LDAPS/StartTLS, exact TLS trust/name, escaped lookup, stable governance, `entryUUID`, simple bind only; no NTLM/MD4/GSSAPI |
| Active Directory | Confidential LDAP-compatible directory client | Visible but disabled; Samba binary/group compatibility locally qualified, Windows/channel-binding transport still planned | `objectGUID`/group SID, channel binding, no NTLM/plaintext fallback; baseline assurance only |

See [Direct LDAP and Active Directory identity](../DIRECTORY_IDENTITY.md) for the exact current contract and remaining adapter work.

The authoritative design and current implementation mapping are in [Production identity and privileged access](../PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md).

## MFA and assurance

MFA is optional unless the organization selects a policy that requires enhanced or high assurance. For OIDC or SAML-brokered access, the IdP or broker performs MFA. PQCScan validates governed assurance and authentication freshness from exact claims; it does not store TOTP seeds, WebAuthn credentials, recovery codes, or other MFA authenticators.

Direct LDAP, Active Directory, and password-only profiles provide baseline assurance because bind or password success does not carry a standardized upstream MFA assertion. Organizations that require MFA should place those directories behind an assurance-capable OIDC or SAML 2.0 broker.

## Safe configuration workflow

Use this workflow for every provider:

1. **Authenticate as a current private administrator.** Installer bootstrap is not accepted for provider configuration.
2. **Choose the access plane.** User and administration planes are configured independently.
3. **Create an inactive provider candidate.** Record the exact profile, provider name, protocol, endpoints, public trust, client identifier, immutable configuration version, and stable group mapping.
4. **Reference secrets.** Keep client secrets and bind credentials in approved deployment custody. Browser settings and generic configuration must contain references only.
5. **Test validation.** One exact successful test identity proves issuer or directory identity, TLS trust, subject, group, assurance, freshness, denial behavior, and audit attribution without creating a normal session or role.
6. **Review mappings and policy.** Email, username, domain, display name, wildcard, and regex matches cannot grant authority. One administrator is sufficient by default; policy may require fresh assurance or additional approval.
7. **Enable or cut over atomically.** Activate the exact tested version only when its login/session runtime is available, update the one plane binding/routes, revoke incompatible sessions and audit all-or-none. This operation never consumes bootstrap or reopens setup. The private status view is advisory; deployed activation remains unavailable until approved production sources/listeners are composed and qualified.

In production mode, Test Provider uses ADR 0197's exact resolver. The server binds the current provider version and configuration digest to the configured trust reference, callback, relying party, explicit public-PKCE or custody-reference mode and access plane. OIDC, SAML-brokered and LDAP sources are deployment-selected; the browser cannot provide or replace them. A missing, stale, changed or unavailable source stops the test. Credential, token, password, private-key, raw assertion and trust bodies never enter provider configuration, browser result, PostgreSQL proof or audit.

ADR 0198 adds the operational guard around these routes: authenticated rate windows shared by all replicas, a deployment deadline and bounded operator retention. Retention is not an identity-provider delete operation and never removes the current policy, minimized provider test evidence or audit. See [browser support](../SUPPORTED_BROWSERS.md) for the exact distinction between engine evidence and native branded-browser approval.
8. **Verify failure behavior.** Provider outage, changed keys, stale assertions, revoked users, wrong groups, and wrong tenants must fail closed without fallback.

The administration UI and approved automation use the same versioned provider-management operations. The UI reaches them through the private Go BFF and same-origin generated client. Non-browser clients require separately governed API identity and capabilities; they cannot replay a browser session or bypass organization policy. Both paths produce the same expected-version/idempotency receipts and immutable audit records. These privileged operations are never exposed on the public dashboard listener.

Only bounded provider metadata, public trust material and opaque custody references belong in these requests. Do not paste OIDC client secrets, LDAP/AD bind passwords, private keys, tokens or assertions into the UI or generic administration API.
9. **Retain evidence.** Use the relevant [identity qualification runbook](../qualification/OIDC_SAML_QUALIFICATION.md) or [LDAP/AD qualification runbook](../qualification/LDAP_ACTIVE_DIRECTORY.md).

## OIDC configuration requirements

The current OIDC contract requires HTTPS discovery, authorization and token endpoints; exact issuer and client ID; authorization code flow with PKCE S256; nonce, audience, expiry, signature, and optional `at_hash` validation; an asymmetric algorithm allowlist; bounded no-redirect provider transport; immutable subject identity; one configured stable group claim; exact ACR/required AMR; and maximum authentication age.

Production must provide approved client authentication and token custody, durable intent/proof/session state, trusted gateway handling, rotation/revocation operations, and live-provider qualification. Use [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) as the protocol reference; PQCScan’s stricter application contract remains authoritative for this product.

## SAML 2.0 configuration requirements

The preferred architecture puts SAML complexity in an approved broker:

```text
enterprise SAML 2.0 IdP -> approved broker/SP -> pinned OIDC -> PQCScan
```

The evaluation broker validates signed SAML 2.0 responses and emits the same exact federated facts expected by PQCScan through a one-use OIDC-facing broker-code contract. It pins one IdP entity, SP entity, ACS URL, public signing certificate, persistent NameID, group and AMR attributes; rejects IdP initiation, unsigned/SHA-1/duplicate/replayed/malformed assertions, wrong audience/recipient/response correlation and group/assurance substitution; and retains no raw assertion or bearer body. This avoids embedding a second browser-session protocol parser in every PQCScan service while preserving modular provider choice.

Source 0.100.0 provides atomic managed-local-to-external and external-to-external transitions, old-session revocation and explicit maximum-thirty-minute rollback in PostgreSQL. ADR 0190 requires exact fresh deployment runtime capability for OIDC, SAML-brokered and LDAP before external activation and external restoration. ADR 0191 projects only exact `Available`/`Unavailable` status to the private UI; confirmation never trusts that prior observation. B3D2 handlers remain locally tested with evaluation-only sources. No shipped listener consumes this workflow; production sources, sessions/listeners and live qualification remain later B4 work. See the [provider browser workflow](../PROVIDER_BROWSER_WORKFLOW.md).

ADRs 0192/0193 add production source separation plus concrete managed-local grant and credential-custody validation. External administration derives its required group from the exact active candidate/binding and requires an approved external group resolver and exact production token-custody adapter. Their absence denies access; it never reactivates or falls back to managed-local. Durable policy/approval and concrete external adapters remain later B4C/B4D work.

ADRs 0194/0195 persist an explicit provider-change policy for each access plane and expose its guarded private editor. Baseline requires AAL1 authentication no older than 15 minutes and one administrator. A current administrator creates a 15-minute impact proposal. The current policy authorizes apply; optional approval comes from a different current administrator, is exact to the actor/command/current policy and lasts at most five minutes. The applying session must already satisfy the proposed assurance/freshness, and enabling two-administrator enforcement requires that second administrator during opt-in. Existing tenants without rows use **Initialize policy baseline**; the operation can add only missing exact baselines.

Do not confuse this with cryptographic posture policy. It controls who may change OIDC, SAML 2.0, LDAP or other provider configuration and cannot set asset readiness colors. No OPA/Rego runtime is used here.

Policy versions are never edited or deleted in place. Use **Edit policy** or **Reset to baseline** to create a reviewed replacement. Use **Withdraw proposal** to append a cancellation receipt for your own actionable proposal. The active list contains only proposals for the exact current policy; applied, withdrawn, superseded and expired entries remain in bounded history.

See the [OASIS SAML 2.0 standard](https://docs.oasis-open.org/security/saml/v2.0/) and [qualification plan](../qualification/OIDC_SAML_QUALIFICATION.md).

## LDAP and Active Directory requirements

Direct directory authentication must use confidential authenticated transport with exact CA and server-name validation, bounded escaped searches, empty-password denial, referral denial unless separately reviewed, stable immutable directory identifiers, exact group mappings, throttling, generic errors, and protected bind-credential references. Email and display name are profile attributes, not identity keys.

The provider-neutral LDAP adapter and evaluation login/session runtime are built behind separate trust, service-custody, admission, route, governance and session seams. USER and ADMINISTRATION use different route sets/cookies; every session revalidates the exact active route and stable governance authority. ADR 0186 removes NTLM/MD4 and every alternate bind mechanism from PQCScan's directory wire dependency; this does not disable or modify NTLM in a customer's environment. PQCScan authentication requires simple bind over verified TLS or another approved provider such as OIDC/SAML. ADR 0189 locally verifies Samba's binary GUID/SID and bounded direct/nested group shape, but deliberately supplies no AD login transport or channel-binding claim. There is no production source/listener composition yet and Active Directory remains disabled. See [LDAP protocol RFC 4511](https://www.rfc-editor.org/rfc/rfc4511), [ADR 0185](../adr/0185-provider-routed-ldap-login-session-foundation.md), [ADR 0186](../adr/0186-simple-bind-only-internal-ldap-wire-fork.md), [ADR 0189](../adr/0189-samba-ad-compatible-binary-identity-and-groups.md), and the [LDAP/Active Directory qualification plan](../qualification/LDAP_ACTIVE_DIRECTORY.md).

The private UI accepts an LDAP DRAFT with directory schema 1.0.0, endpoint/TLS/name/base/attribute bounds, one stable group entryUUID and versioned trust/custody references. Configuration never accepts a bind password or certificate body. The test/login forms accept one user password for one request and clear it. Passing the test alone does not enable LDAP. Backend cutover requires a fresh exact runtime capability; the UI enables review only when the exact runtime status is available, then the server checks independently during execution. Active Directory cannot be submitted even if a browser removes the disabled-option attribute.

## Account linking and migration

PQCScan prohibits automatic linking by email, username, or display name because those values are mutable and may be reassigned. External identities bind to the exact configured provider plus immutable issuer subject. Migration to another provider is a current-administrator stage, test, enable/cutover and session-revocation operation. A deliberately retained prior configuration may be restored only by an explicit governed rollback; outage never triggers migration or fallback.

## Common failure checks

- Confirm the configured access plane and profile; mixed profiles are rejected.
- Confirm browser origin, callback URI, cookie audience, and TLS trust.
- Confirm issuer, client ID, provider configuration digest/version, subject, and exact group identifier.
- Confirm ACR, AMR, and authentication age when assurance is required.
- Confirm the provider is not an evaluation adapter in production composition.
- Confirm time synchronization before diagnosing expiry or freshness failures.
- Review safe audit codes; do not log tokens, assertions, passwords, client secrets, or bind credentials.

Generic authentication failures are intentional at the browser boundary. Use protected server-side audit correlation rather than returning provider details to the user.
