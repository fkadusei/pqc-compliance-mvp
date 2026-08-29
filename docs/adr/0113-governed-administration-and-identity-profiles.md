# ADR 0113: Governed administration console and explicit identity profiles

## Status

Accepted as architecture and tracked implementation order. This decision is built documentation only. No administration mutation, local password verifier, LDAP/Active Directory adapter, MFA mechanism, secret store, schema, migration, or production identity qualification is implemented by this ADR.

ADR 0117 and `ADMIN_UX_TASK_CATALOG.md` refine this decision with stable operation/risk/approval contracts and a future sponsored non-human administration boundary. They do not change the human identity profiles or implement an agent capability.

## Context

PQCScan has an authenticated read-only dashboard, six governed browser roles, an evaluation OIDC/session path, and many administrator-only control-plane APIs. It does not yet have an administration page. The product must support local lower-environment testing while production customers use organization-controlled identity such as OIDC, SAML, LDAP, Active Directory, or an approved broker in front of another central identity database.

A generic settings page, first-browser-wins bootstrap, automatic OIDC-to-password fallback, direct access to arbitrary corporate user tables, or browser submission of tenant/role/secret authority would create unacceptable takeover and downgrade paths. Platform operation and organization administration must also remain distinct in managed, dedicated, BYOC, on-premises, and air-gapped deployments.

## Decision

### Two administration planes

PQCScan distinguishes:

- **deployment/platform administration**, which controls installation, networking, PostgreSQL, TLS, workload identity, external secret custody, backups, upgrades and service health; and
- **organization administration**, which controls one tenant's governed users, role mappings, assets, integrations, schedules, policies, imports, notifications and organization audit.

The existing `platform-operator` role does not gain customer posture, policy or evidence access. A future deployment administrator is authenticated by the deployment boundary and receives no implicit organization membership. Cross-organization support access requires a separate time-bounded, customer-approved, audited delegation design; it is not introduced here.

### Explicit identity profiles with no fallback

Each deployment activates one closed user-authentication profile through operator governance:

| Profile | Intended use | Status |
|---|---|---|
| `local_password_evaluation_v1` | Local development and controlled test environments | Planned |
| `oidc_authorization_code_pkce_v1` | Preferred production web federation | Evaluation adapter built; production qualification planned |
| `saml_brokered_oidc_v1` | SAML 2.0 terminated at an approved broker that presents OIDC to PQCScan | Planned qualification |
| `ldap_directory_bind_v1` | On-premises or air-gapped LDAP/Active Directory where federation is unavailable | Planned |
| `organization_identity_plugin_v1` | Individually approved provider behind a strict contract, typically brokering a central database | Reserved, unselectable |

The browser cannot choose a profile. A configured provider outage fails closed. OIDC, LDAP, local password, or future plugin failure never falls back to another profile. Production cannot select the evaluation local-password adapter. An emergency/break-glass profile is a separate future decision, disabled by default, and cannot be hidden inside normal fallback behavior.

Microsoft Entra ID and similar federation services should use OIDC or SAML rather than direct LDAP. Direct LDAP/Active Directory requires authenticated confidential transport, exact CA/server identity, bounded search, escaped filters and distinguished names, empty-password denial, referral closure, pre-bind throttling, safe group resolution and no password persistence. PQCScan authenticates a subject; organization and roles still come from governed mappings of immutable identifiers such as issuer/subject, SID, objectGUID or entryUUID.

PQCScan will not connect to arbitrary organization user tables through configurable SQL. A customer-specific database must be placed behind an approved OIDC/SAML broker or a separately reviewed strict identity plugin. SCIM may later provision identities but does not replace authentication.

### First-launch bootstrap is outside ordinary browser authority

No browser visitor may claim the first administrator. Installation creates an immutable bootstrap plan through the CLI, installer, or approved deployment system:

- evaluation may provision one time-bounded, one-use local activation credential and fixed organization/subject mapping;
- production provisions the external provider configuration plus at least one immutable external identity or group mapping before the public login route is enabled; or
- a production setup ceremony may use a one-time operator-issued activation capability on an isolated setup listener, which is permanently disabled after verified external login.

Bootstrap is transactionally single-winner, expiry-bound, auditable and unable to accept organization, role, provider endpoint or secret authority from browser content. Resetting bootstrap is a separate operator recovery ceremony, not a database edit or ordinary password-reset flow.

### Password and MFA boundary

The future local evaluation adapter stores only algorithm-labelled salted verifier records, never plaintext or reversibly encrypted passwords. Fast content digests are forbidden. The verifier profile, parameters, pepper authority, migration, rehash and downgrade rules require crypto-agility registration before implementation. Local password submission requires authenticated TLS, generic errors, account/source throttling, bounded work factors, breached-password blocking, safe Unicode/length rules, session rotation and secret-free audit.

Password-only administration cannot support a production-qualified defense or financial profile. Future administrator MFA and step-up operations should prefer phishing-resistant WebAuthn/FIDO2, with separately governed recovery. TOTP may be an additional compatibility adapter but is not treated as phishing resistant. Password change, authenticator recovery, provider remapping and role elevation revoke affected sessions.

### Domain-specific administration, not a generic settings store

The administration UI remains the static React application behind the Go BFF. It receives separate domain-specific read and mutation operations, never an arbitrary `/admin/*` proxy, database connection, JSON settings bag, script, query language or provider URL relay.

Every mutation requires authenticated current governance, a specific capability, organization scope, strict versioned schema, idempotency key, expected current version, server UTC, bounded confirmation or step-up where required, immutable before/after-safe audit and closed errors. The browser cannot set actor, organization, effective policy status, credential, network authority or audit result.

### Secret-reference-only browser configuration

The UI may manage validated opaque references and non-secret provider metadata. It never accepts, displays, retrieves or persists PostgreSQL DSNs/passwords, TLS private keys, KMS/HSM credentials, OIDC client secrets, LDAP bind passwords, Vault tokens, GitHub App key material, bootstrap/recovery capabilities or provider bearer tokens. Secret material is provisioned through the deployment boundary into an approved custody provider. The control plane stores only an allowlisted reference, purpose, provider, version and non-secret status.

### Authentication directory and owner directory remain separate

An identity provider proves who can sign in. An owner-directory provider verifies the person responsible for an asset. A governance resolver assigns roles. They may use the same underlying Active Directory but remain separate interfaces, permissions, caches, mappings, failure states and audits. An asset owner record or directory group never grants login or administrator authority by itself.

## Consequences

- The administration console has a complete authority model and implementation sequence without introducing a premature mutation surface.
- Local username/password remains available for lower environments without becoming a production fallback.
- Production organizations retain control of passwords, MFA, disablement and directory lifecycle through standard identity systems.
- Initial production administration requires deployment-provisioned external identity or a separately isolated one-time setup ceremony.
- Provider configuration, directory mappings, policy operations and notifications can be implemented incrementally behind strict capabilities.
- No application/database schema or cryptographic use changes in this decision-only slice. Concrete password, LDAP/AD, MFA, secret-reference and administration mutations each require their own implementation validation and migrations where applicable.

## Rejected alternatives

- **First browser creates the administrator:** vulnerable to first-launch takeover.
- **Fallback to local password when OIDC/LDAP is unavailable:** creates an identity downgrade path.
- **Store organization passwords in PQCScan:** duplicates credential authority and increases breach impact.
- **Connect to arbitrary corporate authentication tables:** unbounded schema, SQL, password-format, locking and secret risk.
- **Let directory group names directly become roles:** mutable text is not immutable governance authority.
- **Use asset ownership as login authorization:** collapses owner data and access-control boundaries.
- **Put every setting in one JSON document:** defeats domain authorization, review, compatibility and safe audit.
- **Allow secret bodies in browser configuration:** expands the browser, BFF, logs and database into credential custody.
