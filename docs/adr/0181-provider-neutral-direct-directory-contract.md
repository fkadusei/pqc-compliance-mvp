# ADR 0181: Provider-neutral direct LDAP and Active Directory contract

## Status

Built and cloud-free tested for `PQC-043C2C`. This ADR's boundary included no LDAP wire adapter, PostgreSQL provider lifecycle, browser login, directory container, or production qualification. ADR 0182 subsequently adds the generic OpenLDAP wire adapter and disposable local/CI gate without changing this contract.

## Context

Organizations may use direct LDAP or Active Directory when OIDC/SAML infrastructure is unavailable. The adapter must not turn mutable usernames, email addresses, display names, distinguished names, directory response fields, or group names into durable application identity or role authority. Password authentication must follow [RFC 4513](https://www.rfc-editor.org/rfc/rfc4513.html); search filters require [RFC 4515](https://www.rfc-editor.org/rfc/rfc4515.html) escaping. Microsoft documents that Active Directory `objectGUID` remains stable across rename/move and that LDAP channel binding helps prevent TLS session relay: [object identity](https://learn.microsoft.com/en-us/windows/win32/ad/object-names-and-identities), [LDAP signing and channel binding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing).

## Decision

Add `internal/identityprovider/directory` schema 1.0.0 with one provider-neutral service for `ldap_v1` and `active_directory_v1`. It returns a minimized authenticated directory identity bound to exact provider configuration version and access plane, with no organization or role assertion. Generic LDAP uses canonical `entryUUID` for people and group entry UUIDs. Active Directory uses canonical `objectGUID` for people and canonical decimal SIDs for groups; leading-zero or out-of-range aliases fail. A future governance resolver maps the exact configured provider plus these stable IDs to application membership and roles. Login names and DNs are transaction-local lookup/bind inputs.

Configuration contains only server-governed public metadata and versioned `trust:`/`custody:` references. It fixes one endpoint, TLS mode, server name, trust, service-bind custody, base DN, login attribute, object class, stable-ID schema, group strategy, group bound, and timeout. Secret bodies, arbitrary filters, multiple endpoints, referrals, algorithm selection, and plaintext LDAP are absent. LDAPS and StartTLS are allowed, but `Connect` must return only after TLS is established and verified. The service rechecks encryption, integrity, TLS 1.2-or-newer, exact server name and trust after every bind/search boundary. Direct Active Directory requires separate channel-binding evidence from both the service bind and the user bind; a connection-wide claim is insufficient. Failure never selects another endpoint or provider.

A mandatory admission interface executes before connection for source/account throttling. It receives an ephemeral login input and must not log it. The service credential remains in approved adapter custody; only its reference crosses the domain seam. The user password is a copied, zeroable byte value, excluded from JSON and formatters. A transport can access only a temporary copy which is cleared after its callback. Empty/destroyed/oversized passwords fail before admission or network access.

The service builds one exact `AND` search filter from fixed object class/login attribute plus RFC 4515-escaped input, sets a two-entry size limit, and prohibits referrals. Zero, duplicate, disabled, malformed, oversized, or noncanonical results fail generically. The returned DN is conservatively validated before user bind. Service-bind/protocol/outage failures return a closed unavailable error; missing/wrong/disabled users return the same unauthenticated class. Raw transport errors never cross the boundary. The connection must close successfully before authentication is returned.

Register `directory-identity-protocol` profile `directory-tls-server-auth-v1` in crypto agility. TLS version negotiation belongs to the reviewed protocol adapter; tenants and targets cannot select algorithms. TLS below 1.2, unknown versions, server/trust substitution, and missing AD channel binding fail closed. A successor follows an explicit dual-qualification and session-revocation migration with no insecure fallback.

## Consequences and next work

The contract is testable without a real directory and preserves cloud-free development. Fake transport tests cover order, escaping, identity/group schemas, password lifecycle, rate admission, state downgrade, ambiguity, cancellation, error closure, and no fallback. This is not a wire implementation.

Next, add a pinned disposable OpenLDAP LDAPS/StartTLS adapter and container gate. Then add Samba AD-compatible binary `objectGUID`/SID/nested-group behavior and the Windows Server AD DS qualification runbook. Concrete adapters must implement bounded BER/LDAP parsing, certificate rotation, connection pooling without security-state reuse, referral closure, service credential rotation, binary ID conversion, group expansion bounds, outage recovery, audit correlation, and platform-specific signing/channel-binding behavior.
