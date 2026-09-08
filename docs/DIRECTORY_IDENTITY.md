# Direct LDAP and Active Directory identity

## Current capability

PQCScan now has a built provider-neutral contract and a locally qualified generic OpenLDAP wire adapter. The disposable gate authenticates over LDAPS and mandatory StartTLS on an internal-only Docker bridge. No login page, provider lifecycle persistence, production custody/trust source or Active Directory wire adapter exists yet. The next slice adds Samba AD-compatible identifier/group behavior without claiming Microsoft AD equivalence.

This provider family can later serve either the user portal or private administration portal. Each plane still has one active primary provider. Direct directory authentication is baseline password assurance only. Organizations that require MFA should place OIDC or a SAML-capable broker in front of the directory; PQCScan does not store or perform directory MFA.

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

`make test-openldap-directory` generates all temporary certificates/passwords, runs the digest-pinned OpenLDAP server and cross-built PQCScan client in separate non-root containers on an internal-only bridge, verifies positive and denial paths, then removes the containers, network and generated material. It publishes no directory port and uses no host credentials. The pinned legacy image is a test fixture only and must never be promoted to production.

See [ADR 0181](adr/0181-provider-neutral-direct-directory-contract.md), [ADR 0182](adr/0182-disposable-openldap-wire-qualification.md), [authentication configuration](admin/AUTHENTICATION_CONFIGURATION.md), and [production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md).
