# ADR 0189: Samba AD-compatible binary identity and bounded groups

## Status

Accepted, built and locally qualified for the exact disposable Samba compatibility profile. This is AD-shaped schema evidence only. It is not a production Active Directory transport, Microsoft Windows Server AD DS qualification, or authorization to enable Active Directory in the UI.

## Context

The provider-neutral directory contract already requires Active Directory identities to use binary `objectGUID` values and canonical group SIDs. Its group strategy is `AD_TOKEN_GROUPS_SID_V1`, but the generic OpenLDAP transport intentionally rejects Active Directory and returns no channel-binding evidence. Unit fixtures alone cannot prove Samba's actual binary LDAP encoding or the way `tokenGroups` includes direct and nested security groups.

Reintroducing NTLM, MD4, SASL/GSSAPI, mechanism negotiation or an implicit fallback would contradict ADR 0186. Treating a simple bind over verified TLS as Microsoft channel binding would manufacture assurance. A Samba container also cannot establish compatibility with supported Windows Server AD DS or an organization's actual directory.

## Decision

Add closed Active Directory interpretation helpers to `internal/identityprovider/directory`:

- decode exactly 16 binary `objectGUID` bytes, applying the AD GUID mixed-endian wire format and returning one canonical lowercase UUID;
- decode only revision-1 binary SIDs with one through fifteen sub-authorities, exact length, 48-bit identifier authority and 32-bit little-endian sub-authorities;
- require one canonical `userAccountControl` and one `msDS-User-Account-Control-Computed` value, require a normal human account type, and treat disabled, locked, password-expired or machine/trust-account state as ineligible;
- perform a unique size-two user search under the configured bounded base, followed by one base-object `tokenGroups` read for the exact returned DN;
- cap `tokenGroups` at the configured maximum, canonicalize and sort SIDs, and reject malformed or duplicate values; and
- use `tokenGroups` as the server-computed transitive group closure instead of recursively traversing attacker-shaped `memberOf` graphs.

The generic connection can execute this AD-shaped read path after an exact verified TLS connection and service bind. `NewLDAPTransport` continues to reject Active Directory. Its non-empty simple bind continues to return `ChannelBindingVerified=false`, so `Provider` cannot use this compatibility path to authenticate a user or create a session. A later independently reviewed Active Directory transport must satisfy the existing service/user channel-protection contract without restoring a prohibited mechanism.

Add `make test-samba-directory` using OCI index `docker.io/smblds/smblds@sha256:ec2b06365a249a6ccc44272ca710d15dd3ee035f7612bce0885fd4d4a0cadc8b`, exact AMD64 manifest `sha256:9790814d2b6121f2afa1574be8fb286aea5eb3ef5f062b757948eaa691570aa9`, exact ARM64 manifest `sha256:9e790e80d36e9fd57df9d49a27e0fe108f775383835f4e8bc1e74e74b9ba2b68`, and source revision `9dd2c3e29383fcd90b4cf32733a8990afa33e39e`. The image is a developer/CI Samba AD Lightweight Directory Services fixture, not a PQCScan production base. The harness:

- creates a disposable domain, service user, ordinary user, direct groups and a nested security group;
- keeps random password values out of Docker configuration and ordinary output;
- generates a two-day ECDSA P-384 test CA and exact-DNS server certificate before startup, deletes the CA key immediately after issuance, provisions the fixed synthetic domain with explicit TLS file settings, mounts the server leaf key read-only only into Samba, and mounts only public CA material into the PQCScan client;
- uses a Docker `--internal` bridge with an explicit certificate-name alias and exact returned internal IP for routing while TLS continues to verify the configured FQDN, no published host port, no external egress, dropped capabilities and bounded processes/memory/CPU;
- cross-builds a non-root Linux client for the Docker engine architecture;
- proves exact CA/name, UPN and `sAMAccountName` convergence on the same `objectGUID`, direct and nested group SID presence, group overflow denial, wrong-trust denial and stopped-server outage closure; and
- runs the existing source/dependency and Linux/Windows AMD64/ARM64 prohibited-symbol gate before the live test.

The harness deletes its exact returned container/network IDs and temporary material. Password, private-key and raw LDAP response bodies are not retained as test artifacts. Ordinary pull-request CI runs the gate; the identifier parser also has bounded fuzz coverage. Pre-generated test TLS material avoids treating the image's asynchronous certificate generation/health timing as application evidence.

## Consequences and next work

PQCScan now has locally qualified evidence for Samba's binary identifier and transitive group shape. It still has no enabled Active Directory candidate, AD login/session transport, production trust/custody/admission source, packaged listener or production status projection.

Windows Server AD DS remains a separate qualification step for real LDAPS certificates, server policies, supported channel binding/signing, identifier/group/account behavior, certificate rotation, outage/failover and audit correlation. Approved customer or managed directories additionally require least-privilege, scale, HA, recovery and independent evidence. Samba results cannot be relabelled as either level.

The current LDAP client bounds entry counts, attribute counts used by the adapter, identifier sizes, groups and operation time, but the retained BER library does not yet expose an independently enforced total response-byte/allocation ceiling. Production qualification must add that wire budget and malicious/oversized response tests; a configured group count alone is not sufficient resource-exhaustion protection.
