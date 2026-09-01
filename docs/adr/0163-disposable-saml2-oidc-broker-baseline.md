# ADR 0163: Disposable SAML 2.0-to-OIDC broker baseline

## Status

Accepted and implemented for `PQC-043C2B2` with source 0.93.0. The isolated evaluation SAML 2.0 service-provider boundary, one-use broker-code handoff and existing five-fact federated proof composition are built and locally exercised with disposable signed assertions. No production adapter, metadata fetch/rollover, durable code/proof persistence, activation, browser listener/session, logout, live IdP or production qualification is added.

## Decision

SAML remains outside the PQCScan browser and control-plane services. `internal/identityprovider/samlbroker` is a separate provider adapter implementing the existing `federatedproof.Authenticator` boundary. It accepts only SP-initiated SAML 2.0 HTTP-POST assertions for one exact IdP entity, SP entity, ACS URL, pinned public signing certificate, persistent NameID format, group attribute and authentication-method attribute. It projects only broker issuer, immutable subject, canonical groups, ACR, AMR, authentication time and governed strength. Email, username, display name, unknown attributes, raw XML, signatures, response/assertion IDs and certificate bodies do not enter the federated proof.

The adapter uses `crewjam/saml` 0.5.1 with `goxmldsig` 1.6.0 for XML signature and SAML condition validation behind a stricter PQCScan preflight. The preflight bounds encoded/decoded size, concurrency, XML depth/elements/attributes and active replay records; permits at most one exact standard XML declaration; rejects directives, other processing instructions, comments, encrypted assertions, multiple assertions, duplicate IDs/references and signatures outside the exact Response/Assertion locations; and permits only exclusive canonicalization, enveloped transforms, SHA-256/384/512 digests and RSA/ECDSA SHA-256/384/512 signatures. SHA-1, MD5, HMAC, unsigned assertions, unknown algorithms and implicit fallback fail closed. The pinned certificate must be currently valid, signing-authorized and at least RSA-2048 or ECDSA P-256. The slice raises the minimum toolchain to Go 1.26.6 and upgrades `x/crypto` to 0.55.0, `x/text` to 0.41.0 and gRPC to 1.82.1 after the official vulnerability gate identified reachable fixed-version issues; vulnerable versions are not retained for compatibility.

After library verification, PQCScan independently requires exact SAML 2.0 version, issuer, audience, destination, recipient, response and subject-confirmation `InResponseTo`, bearer confirmation, validity window, persistent NameID qualifiers, one authentication statement, bounded authentication age, one unique group attribute and one unique AMR attribute. Changed group, assurance, subject, provider or timing facts cannot satisfy the server-owned federated configuration.

Successful SAML intake issues one 256-bit opaque broker code under the registered `opaque-random-sha3-384-v1` `saml-broker-code` purpose. Only its digest and the safe projection remain in bounded evaluation memory. The OIDC-facing callback consumes it once and emits the same schema-1.0.0 federated assertion used by native OIDC. This is a broker-code contract compatible with the future OIDC broker boundary, not a deployable OIDC authorization/token server.

The adapter descriptor is evaluation-only. Production mode cannot select it and no outage, protocol, certificate, algorithm or evaluation fallback exists. SAML assertion bodies are transient protocol input and are never persisted or logged. The adapter contains no SP decryption/signing private key, rejects encrypted assertions and creates no application session or role.

The SAML protocol use is registered as `saml2-post-xmlsig-oidc-broker-v1` in the product crypto-agility catalog. Provider algorithms are closed protocol requirements, never tenant-selected. A successor must stage exact metadata/trust, qualify overlap and revocation, activate server-side, bound existing sessions and remove the earlier profile without direct-SAML or evaluation fallback.

## Consequences

PQCScan can now exercise both OIDC-native and SAML-brokered production identity semantics against the same exact five-fact proof contract while keeping SAML parsing isolated. Adversarial tests cover unsigned/SHA-1/invalid signatures, wrong issuer/audience/recipient/response correlation, stale assertions, duplicate claims/assertions/IDs, malformed/oversized XML, replay, concurrency, capacity, cancellation, group/assurance substitution and secret canaries.

`PQC-043C2B3` must add forced-RLS federated configuration/proof persistence, revocation and atomic external activation compatibility. `PQC-043C2B4` remains responsible for approved production broker/client custody, metadata and signing-certificate rollover, deployable separated listeners, sessions/logout/revocation, outage/HA/load/recovery and retained live-provider evidence.
