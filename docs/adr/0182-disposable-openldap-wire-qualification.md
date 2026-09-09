# ADR 0182: Disposable OpenLDAP wire adapter and qualification

## Status

Built and locally qualified for the generic-LDAP part of `PQC-043C2C`. This is evaluation-only evidence, not Active Directory compatibility or production qualification.

## Context

ADR 0181 defined a provider-neutral directory contract but had no network implementation. The first executable adapter must prove real BER/LDAP behavior without weakening exact TLS trust/name, stable identity, password custody, group bounds, failure closure or the cloud-free development path.

The maintained Bitnami OpenLDAP image is now commercial-only, while Osixia 1.x is deprecated and uses OpenLDAP 2.4. The last public multi-architecture Bitnami Legacy OpenLDAP 2.6.10 image is therefore acceptable only as a digest-pinned disposable compatibility fixture. It cannot become a production base image. `github.com/go-ldap/ldap/v3` 3.4.14 is used behind the PQCScan adapter because that release includes malformed-response panic and cancellation-leak fixes. Its NTLM/GSSAPI methods are not exposed by PQCScan. A compiled Linux symbol audit nevertheless confirms that the dependency graph links `golang.org/x/crypto/md4` through optional NTLM package initialization; production qualification therefore requires dependency removal/stripping or explicit independent acceptance for the exact binary profile.

## Decision

Add `LDAPTransport`, implementing ADR 0181's `Transport` and `Connection` interfaces for generic LDAP only. Construction rejects Active Directory until the separate AD signing/channel-binding and binary-identifier adapter is qualified. The exported constructor uses the standard context-aware network dialer; the contained test-only dialer override cannot be selected by production configuration.

Public trust and service credentials use separate purpose-specific interfaces. Trust resolution must return the exact requested version and at most 64 KiB/16 unique CA certificates; leaf certificates, non-certificate PEM, duplicate anchors, trailing data and private-key blocks fail. TLS pins the configured DNS name and roots, permits only TLS 1.2 or TLS 1.3, and never sets `InsecureSkipVerify`. LDAPS completes a context-bound handshake before LDAP starts. StartTLS begins before any bind and cancellation closes the connection.

Each authentication opens one connection and performs exactly one synchronous service-credential callback, service bind, size-two unique user search, bounded reverse group-membership search, user bind and verified close. The adapter independently requires the callback's actual bind result even if a custody source discards it. It reconstructs and compares the exact login filter before network use. Searches never dereference aliases or chase referrals. Only canonical `entryUUID` person/group IDs survive. More groups than the governed maximum fail closed. Zero/duplicate users are returned to the domain as generic unauthenticated outcomes before group reads. There is no endpoint, trust, provider or plaintext fallback.

The service/user password byte copies are cleared by their custody boundaries. The reviewed go-ldap simple-bind API requires a short-lived Go string to encode the LDAP request; PQCScan scopes it to the synchronous call, retains no reference, emits no raw error and never stores or logs it. Replacing the dependency or adding a byte-oriented bind implementation remains possible behind `Connection` without changing provider/domain callers.

Add a Docker gate using `docker.io/bitnamilegacy/openldap@sha256:966fd39ed25813890e9bd57dac56def163bbcfe64967e0bae59ab018d505bd93`. It generates two-day ECDSA P-384 CA/server certificates and random test passwords in a private temporary directory, stores only disposable SHA-512-crypt verifiers in synthetic LDIF, and deletes everything at exit. CA signing keys never enter either PQCScan test binary or the directory container. The server and a cross-built non-root PQCScan test binary run on one Docker `--internal` bridge; a blocking egress probe must fail. No directory port is published to the host. Cleanup targets only the exact container/network IDs returned by successful creation, never a guessed name.

The local/CI gate proves LDAPS, mandatory StartTLS, identical stable identity/group projection, wrong password, missing and duplicate users, RFC 4515 injection input, group overflow, wrong CA, certificate-name substitution, wrong service credential, LDAPS-to-plaintext downgrade and server outage. Ordinary unit/race tests retain malformed trust, callback, cancellation and contract coverage.

## Consequences and next work

Generic LDAP now has a real wire implementation and a reproducible local/CI gate. No login route, provider lifecycle persistence, production custody source, production trust source, connection pool, live certificate rotation, directory lock-state standardization, timing equalization, session revocation or HA/load evidence is added.

The test image is frozen legacy software and must remain isolated, disposable and evaluation-only. Production must select and independently qualify a supported OpenLDAP/vendor image or managed directory with SBOM/provenance, vulnerability response, least privilege, rotation, outage/recovery and audit evidence. At this ADR's completion, the go-ldap build was barred from production qualification because it linked MD4/NTLM. ADR 0186 subsequently resolves that specific blocker with a simple-bind-only internal subset and mandatory dependency/symbol audit. Adapter source and governance tests continue to prohibit every NTLM/GSSAPI/unauthenticated-bind call.

Next, add the pinned Samba AD-compatible gate and an AD-specific adapter for binary `objectGUID`, canonical SIDs, direct/nested groups, signing/channel binding and account-state semantics. Samba evidence cannot be relabelled as Microsoft AD DS qualification.
