# Direct LDAP and Active Directory identity

## Current capability

PQCScan now has the provider-neutral contract, locally qualified OpenLDAP wire adapter, LDAP candidate administration/test and provider-routed login/session foundations for separate USER and private ADMINISTRATION planes. Exact stable UUID/group governance, safe PostgreSQL sessions and typed runtime-capability-gated cutover pass controlled local tests. ADR 0186 removes the former linked NTLM/MD4 implementation. ADR 0189 separately qualifies binary `objectGUID`, canonical SID, account-state and bounded transitive `tokenGroups` behavior against a pinned Samba AD-compatible fixture. The ordinary store and React activation remain closed because production trust/custody/admission/session-governance/form sources, packaged listeners and capability-status projection are not built. Active Directory remains disabled because the current simple-bind path cannot provide the contract's mandatory AD channel-binding evidence; Samba is not Microsoft AD qualification.

The evaluation runtime can serve either the user portal or private administration portal through mutually exclusive route sets and different cookie names. Each plane still has one active primary provider. Direct directory authentication is baseline password assurance only. Organizations that require MFA should place OIDC or a SAML-capable broker in front of the directory; PQCScan does not store or perform directory MFA.

## Identity and role model

- The typed login name finds an entry but never becomes durable identity.
- Generic LDAP identity uses `entryUUID`; group mappings use group entry UUIDs.
- Active Directory identity uses `objectGUID`; group mappings use canonical decimal SIDs. Alternate leading-zero or out-of-range SID strings are rejected.
- DN, email, `uid`, UPN, `sAMAccountName`, display name, domain text, and group names cannot grant roles.
- PQCScan governance maps the configured provider plus stable identity/group IDs to application membership and roles after authentication.

Microsoft recommends `objectGUID` for durable references because it survives rename and move: [Object Names and Identities](https://learn.microsoft.com/en-us/windows/win32/ad/object-names-and-identities).

## Required secure configuration

The schema accepts one exact FQDN endpoint using either `ldaps://host:port` or `ldap://host:port` with mandatory StartTLS. Plain LDAP bind is impossible. The server name must match the endpoint and reviewed certificate trust reference. A service account password is represented only as `custody:<id>:v<n>` and must be resolved inside a future approved transport adapter. Passwords, certificates, keys, tokens, and bind-secret bodies are not configuration fields.

Generic LDAP requires TLS confidentiality/integrity and TLS 1.2 or newer. Active Directory additionally requires channel-binding evidence for both service and user binds. See [RFC 4513](https://www.rfc-editor.org/rfc/rfc4513.html) and Microsoft [LDAP signing guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing).

Login attribute, user object class, base DN, stable-ID attribute and group strategy are fixed server configuration. The service constructs and escapes the search filter; administrators cannot enter a filter template. Searches request at most two users, require exactly one, prohibit referrals, and bound group results. The connection security state is checked again between service bind, search and user bind.

The generic adapter uses a second bounded search for groups containing the authenticated DN through `member` or `uniqueMember`, then returns only each group's canonical `entryUUID`. Group names and DNs never grant roles. The current adapter opens a fresh connection for each authentication; pooling remains deliberately absent until security-state reuse, rotation and outage behavior are qualified.

The AD-compatible reader converts the exact binary GUID/SID wire formats and reads `tokenGroups` once at base scope for the exact uniquely returned user DN. `tokenGroups` supplies Samba's transitive security-group closure, so the client does not recursively traverse attacker-shaped nested groups. Results are capped, sorted and duplicate-free. Required `userAccountControl` and computed state values admit only a normal human account and close disabled, locked, password-expired, machine and trust accounts. This reader is compatibility machinery only: no exported AD transport can supply the separate bind channel evidence required for authentication.

## Password and failure handling

The caller provides a nonempty zeroable password object and destroys it after the request. The transport sees a temporary copy which is cleared on return. No password or login string appears in the result, JSON, log contract, audit contract, or report. A pre-bind admission component is mandatory for throttling.

Missing users, duplicate users, disabled users and wrong passwords return one generic authentication failure. Directory outages and protocol/security failures return a generic unavailable class for the private service layer. Raw server messages are not returned to users. No failure selects managed-local, another server, or a different provider automatically.

## Configuration fields

| Field | Meaning |
|---|---|
| `identity_profile` | `ldap_v1` or `active_directory_v1` |
| `access_plane` | `USER` or `ADMINISTRATION` |
| `endpoint` | One exact LDAPS or StartTLS endpoint |
| `tls_profile` | Fixed `directory-tls-server-auth-v1` |
| `server_name` | Lowercase certificate/DNS name matching the endpoint |
| `trust_reference` | Versioned public trust reference |
| `service_credential_reference` | Versioned external custody reference |
| `base_dn` | Conservative RFC 4514 distinguished name |
| `login_attribute` | Fixed safe attribute; user input is escaped under RFC 4515 |
| `stable_id_attribute` | `entryUUID` for LDAP or `objectGUID` for AD |
| `group_strategy` | Entry-UUID groups for LDAP or token-group SIDs for AD |
| `maximum_groups` | Server bound from 1 through 256 |
| `operation_timeout_seconds` | Server bound from 1 through 15 seconds |

## Local verification

`make test-directory-dependency-profile` runs fully offline, rejects the former LDAP/NTLM modules and prohibited calls, restricts the internal fork to the governed adapter, and audits Linux and Windows AMD64/ARM64 symbols. `make test-openldap-directory` runs that gate first, generates all temporary certificates/passwords, runs the digest-pinned OpenLDAP server and cross-built PQCScan client in separate non-root containers on an internal-only bridge, verifies positive and denial paths, then removes the containers, network and generated material. `make test-samba-directory` separately creates a synthetic Samba AD LDS domain, proves binary IDs and bounded direct/nested group behavior, and verifies trust/overflow/outage denial. Neither gate publishes a directory port or uses host credentials. Both pinned images are test fixtures only and must never be promoted to production.

The private provider screen can create an LDAP DRAFT and run **Test LDAP connection**. The username/password are not configuration, are never placed in generic JSON or storage, and are cleared after the request. The server claims the exact tenant/session/confirmation/candidate before bind and stores only the immutable subject UUID, configured stable group UUID, AAL1 method and bounded timestamps. An uncertain database save may retry only the proof, not authentication. TESTED still means inactive: the ordinary deployment and UI keep enablement blocked until approved runtime sources/listeners and exact capability status are composed.

ADR 0185 now supplies that component behind explicit evaluation contracts. It accepts only the current active LDAP route, matches the exact adapter configuration, maps stable identity/group facts through deployment governance, and creates a provider/binding-version-bound session. Every session use reloads the route and governance authority; membership, role, revocation or provider changes close and revoke it without fallback. ADR 0190 advances runtime capability to schema 1.1 and applies the same exact deployment gate to OIDC, SAML-brokered and LDAP plus external restoration. The current UI does not yet receive capability status, so LDAP enablement remains disabled until B4B and production composition are built.

See [ADR 0181](adr/0181-provider-neutral-direct-directory-contract.md), [ADR 0182](adr/0182-disposable-openldap-wire-qualification.md), [ADR 0184](adr/0184-private-ldap-candidate-test-ceremony.md), [ADR 0185](adr/0185-provider-routed-ldap-login-session-foundation.md), [ADR 0186](adr/0186-simple-bind-only-internal-ldap-wire-fork.md), [ADR 0189](adr/0189-samba-ad-compatible-binary-identity-and-groups.md), the [evaluation login OpenAPI contract](openapi/directory-login.openapi.json), [authentication configuration](admin/AUTHENTICATION_CONFIGURATION.md), and [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md).
