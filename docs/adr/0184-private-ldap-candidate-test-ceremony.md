# ADR 0184: Private LDAP candidate test ceremony

## Status

Built and locally qualified for the controlled LDAP candidate-test profile. The private same-origin handler, one-use PostgreSQL claim/completion and minimized proof are exercised separately and together with the existing encrypted OpenLDAP adapter. No deployable login/session route, production trust/custody/admission source or Active Directory support is claimed.

## Context

An LDAP candidate cannot safely become TESTED from configuration alone. A current administrator must prove one real directory identity belongs to the configured immutable group without turning provider configuration, generic settings, logs, audit or PostgreSQL into password storage. Retrying after an uncertain persistence result must not repeat a directory bind and risk account lockout. A successful test must not activate a provider for which no login/session runtime exists.

## Decision

Add `internal/directorytestflow` and a dedicated private `application/x-www-form-urlencoded` endpoint. The React form is separate from provider configuration and contains one username and password only while the request is active. It uses the existing exact TEST command and one-use administrator confirmation. The endpoint requires direct private HTTPS, exact Host/Origin/Fetch Metadata, host-only session and CSRF cookies, a confirmation header, bounded body/concurrency/time and no proxy/identity headers. It parses the form without converting the password or complete body to an immutable Go string, creates the existing zeroable directory password type and clears all mutable copies.

The server derives a purpose-separated SHA3-384 peer correlation under `directory-source-sha3-384-v1`; callers cannot submit source authority. Before LDAP access, migration 073 inserts one forced-RLS claim bound to tenant, session digest, confirmation digest, command, candidate version/configuration/plane and expiry. Migration 074 narrows application INSERT privilege to claim-only columns and requires the exact unconsumed confirmation plus safe audit in a deferred constraint. Login, password, raw address and directory response bodies are absent. A repeated, changed, expired, cross-session or concurrent claim cannot reach the provider.

The resolver must return an authenticator whose exact typed configuration equals the candidate projection. The existing directory provider performs pre-bind admission, exact TLS/trust/name, service bind, escaped size-two lookup, stable UUID/group bounds and user bind. The coordinator accepts only the configured LDAP provider/version/plane, `entryUUID` subject, configured group entryUUID, AAL1 and exact chronology. It retains only this minimized proof for a bounded save-only retry; incoming retry credentials are destroyed without another bind.

Migrations 073/074 extend provider-test evidence as a disjoint union and harden claim authority. OIDC/SAML keep issuer/ACR and no directory kinds. LDAP has no issuer/ACR, exactly `pwd`, AAL1 and exact `ENTRY_UUID` subject/group kinds. Proof insertion, candidate TESTED transition, confirmation consumption, attempt completion, receipt and audit commit together. Active Directory remains rejected. Generic provider-test execution cannot bypass this ceremony. LDAP enablement is rejected until a separately qualified login/session route exists.

## Consequences and next work

Administrators can perform a real one-time LDAP candidate test through the private UI contract. The candidate becomes TESTED but remains inactive. Wrong credentials return one generic authentication failure; provider, network or persistence failures return closed unavailable classifications. No credential is recoverable or replayable.

Next add the provider-route-resolved LDAP login/session foundation for both access planes while preserving private administration reachability, public-user separation, no fallback and source/account throttling. Then qualify Samba AD-compatible binary identifiers/groups and real Windows Server AD DS separately. Production trust, service-custody, admission, listeners, HA, rotation and customer evidence remain later qualification.
