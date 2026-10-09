# PQCScan cryptographic agility contract

ADR 0219 also identifies exact embedded CryptoDB bytes through contentdigest.DefaultAlgorithm. This indirect caller remains under the existing immutable-content-digest purpose; no new primitive, algorithm selector or fallback is introduced.

ADR 0278's non-issuing action-review candidate is another indirect consumer
of `contentdigest.DefaultAlgorithm`. It binds the entire validated report
1.7 through canonical JSON bytes and the existing SHA3-384 immutable-content
profile. `internal/contentdigest` remains the only direct primitive owner;
the proposal exposes no algorithm selector, compatibility fallback, signature
or production-action authority. Any successor must version the proposal
schema and revalidate historical bindings under a reviewed migration.

ADR 0218 local preview reuses the immutable-content-digest registry through internal/contentdigest for canonical report identity and policyprofile.Digest for selected content. New issuance is fixed SHA3-384; no algorithm selector or fallback is exposed. Direct primitive imports remain in the existing registered digest owner; the evaluator is an indirect consumer.

ADR 0178 reuses existing OAuth-state/nonce/login-binding correlations, PKCE and provider-mutation confirmation profiles in the evaluation test coordinator. Its completion digest uses the existing algorithm-labelled SHA3-384 immutable-content profile over the fixed verified-proof structure, bound to the exact attempt/session/command. The browser test request UUID uses the already registered private frontend secure-randomness source. No new algorithm, fallback or tenant-selectable profile is introduced.

ADR 0173 extends the existing `opaque-random-sha3-384-v1` correlation profile with the distinct `provider-mutation` purpose for private confirmations. Migrations 066/067 pin profile/purpose/digest formats; browser commands and schema-1.0 organization policies use the existing algorithm-labelled SHA3-384 content registry. No tenant/browser selects an algorithm. Replacement requires a reviewed successor profile, dual-verification window and explicit migration; unknown profiles fail closed.

## Purpose

PQCScan must be able to replace cryptography used by the product without weakening tenant isolation, evidence integrity, workload identity, result authenticity, or offline compatibility. Crypto agility does not mean accepting arbitrary algorithms from a tenant, target, provider payload, environment variable, or untrusted configuration. Every usable algorithm belongs to a closed, versioned profile controlled by authenticated governance or an explicitly isolated external protocol.

This contract covers cryptography PQCScan performs to protect its own data and authority. Algorithms merely discovered in customer assets remain scanner evidence and do not become product cryptographic authority.

## Enforced rules

1. Every product cryptographic use case has a stable ID in `internal/cryptoagility`.
2. Every entry names its current algorithm/profile, authority source, schema binding, owner, replacement boundary, migration plan, downgrade behavior, compiled implementation files, and any reviewed operational cryptographic sources.
3. Tenant-selected algorithms and silent fallback are forbidden. Unknown product algorithms fail closed; unknown scanned evidence remains explicitly unknown/GRAY.
4. New production Go files or new cryptographic import paths in already-mapped files fail the governance suite until both the source and exact dependency are allowlisted by a registered use case. Non-Go operational cryptographic sources use a separate schema-1.1 closed path/type registry for `scripts/*.sh` and application `web/apps/*/src/*.ts(x)` sources, never the Go import allowlist, and fail on unsafe, duplicate, missing or symlinked files.
5. Product-controlled algorithms use versioned profiles or closed registries. New issuance and legacy verification are separate states.
6. Protocol-required algorithms are isolated to their provider adapter and cannot define PQCScan result, posture, tenant, or policy security.
7. Keys and signatures remain algorithm-bound. A migration registers new key material and profiles; it never reinterprets an existing key under a new algorithm.
8. Migration is explicit: register, qualify, dual-read or all-of sign where required, activate server-side, stop old issuance, retain bounded verification, then retire.
9. Rollback cannot reactivate a deprecated algorithm after the governed cutoff. Compatibility is verification-only unless the registry explicitly identifies protocol-required issuance.
10. AI cannot select, negotiate, activate, or override cryptographic algorithms.

## Current registered use cases

| Use case | Authority | Current profile or algorithm | Replacement boundary |
|---|---|---|---|
| Immutable content identity | Product | SHA3-384 default; reviewed SHA-256/SHA-384/SHA3-512 compatibility | Closed `contentdigest.Algorithm` registry |
| Native result authentication | Product | `ML-DSA-65+Ed25519-v1`; legacy Ed25519 verification | Versioned execution profile and custody adapters |
| GitHub App authentication | Provider protocol | RSASSA-PKCS1-v1_5 with SHA-256 | `AppDigestSigner` and governed provider adapter |
| GitHub webhook authentication | Provider protocol | HMAC-SHA-256 | Provider-neutral discovery adapter |
| Workload transport | Deployment profile | TLS 1.3 and current ECDSA P-384 certificate profile | `transporttls` lifecycle and deployment identity profile |
| Workload enrollment fingerprint | Product compatibility | SHA-384 DER fingerprint in schema 1.0.0 | Versioned identity schema, projector, and authenticator |
| Local static credential digest | Evaluation only | SHA-256 | Static authenticator adapter; production replacement is OIDC |
| Provider credential fingerprint | Product | SHA3-384 correlation profile 1.0.0 | Algorithm-labelled credential lifecycle contract and append-only ledger |
| Secure randomness | Platform | Go `crypto/rand` and browser Web Crypto operating-system CSPRNG contracts | Reviewed entropy seams in owning packages; private provider UI uses `crypto.randomUUID()` only for non-secret idempotency request IDs |
| Git object integrity | Provider protocol | Git SHA-1 or SHA-256 object format | Governed Git repository source adapter |
| Public certificate evidence | Product evidence | SHA-256 evidence fingerprint and X.509 algorithm registry | Scanner plugin plus report schema |
| Vault webhook secret custody | Provider protocol | TLS 1.3, X.509 certificate auth, and Vault KV v2 | Provider-neutral webhook resolver and explicit API adapter |
| Release artifact trust | Provider protocol | OCI SHA-256 plus Sigstore/Cosign v3 bundle profile | Release verifier and cluster admission profile |
| Browser session correlation | Product | 256-bit OS CSPRNG values plus domain-separated SHA3-384 session/login/local-form/local-user-activation/state/nonce/CSRF/provider-session digests under `opaque-random-sha3-384-v1` | Versioned `webaccess` correlation profile and bounded live-session/form verification |
| Browser identity protocol | Provider protocol | OIDC authorization code plus 256-bit PKCE S256, explicit asymmetric provider ID-token JWS and exact JWKS under `oidc-code-pkce-s256-v1` | Provider-neutral identity adapter and BFF authentication profile |
| SAML broker identity protocol | Provider protocol | SAML 2.0 HTTP-POST, closed asymmetric SHA-2 XMLDSIG and one-use opaque broker code under `saml2-post-xmlsig-oidc-broker-v1` | Isolated `federatedproof.Authenticator` broker adapter and versioned provider profile |
| Direct directory identity protocol | Provider protocol | TLS 1.2/1.3 LDAP server authentication/integrity plus mandatory future AD channel binding under `directory-tls-server-auth-v1`; disposable ECDSA P-384 certificates and SHA-512-crypt random-password verifiers are test-only | Provider-neutral directory `Transport`/`Connection`, `TrustSource`/`ServiceCredentialSource` seams and versioned LDAP/AD identity profiles |
| Directory authentication source correlation | Product | Purpose-separated SHA3-384 under `directory-source-sha3-384-v1` | Direct peer-to-admission digest function and future bounded throttle store |
| Browser authentication-intent custody | Deployment profile | Explicit approved KMS/HSM/Vault envelope or opaque custody profile under `auth-intent-custody-v1`; PKCE stays `pkce-s256-v1` | Exact scoped PostgreSQL lifecycle plus no-fallback `AuthenticationIntentMaterialCustody` adapter |
| Browser identity-token custody | Deployment profile | Explicit approved KMS/HSM/Vault envelope or opaque custody profile under `session-token-custody-v1` | Production `TokenCustody` coordinator, exact safe PostgreSQL lifecycle and no-fallback `SessionTokenMaterialCustody` adapter |
| Browser transport | Deployment profile | TLS 1.3 plus deployment-approved X.509 server certificate profile under `browser-tls13-x509-v1` | `pqcscan-web`, separated `webdelivery` listeners and replaceable `transporttls` server/root-client boundary |

ADR 0101 broker trust projection introduces no algorithm choice. Bundle and projected-output state use the registered SHA3-384 immutable-content profile; enrolled certificate fingerprints remain the registered SHA-384 schema 1.0.0 profile; optional CRL signature verification remains within the X.509/TLS workload profile. The deployment cannot select another digest or fall back, and a future successor must migrate bundle state and enrollment schema explicitly.

ADR 0223 widens the canonical claims signed by the existing registered `ML-DSA-65+Ed25519-v1` result profile to include policy-result envelope 1.1.0. It introduces no new signature or tenant-selectable algorithm. New job 1.1.0 cannot be accepted with the old reference-only envelope; historical result verification remains version-bounded. The job's SHA-256 profile pin and the registry's algorithm-labelled digest (currently SHA3-384) are independently checked against the same immutable policy content; reviewed legacy registry digests remain verification-compatible without tenant selection. Any successor digest/signature still requires the catalog's explicit dual-accept, new-issuance stop and retirement plan.

ADR 0205 extends `browser-tls13-x509-v1` with the authenticated-gateway backend role: TLS 1.3, a deployment-approved X.509 client-certificate profile and SHA-384 leaf-DER fingerprint bound to immutable gateway peer schema 1.0.0. Public and private plane profiles are deployment-authored and cannot be tenant or header selected. A successor requires a versioned peer schema, bounded dual trust/fingerprint publication, exact dual-read qualification and explicit retirement without direct-mode or header fallback. Matched web artifacts continue to use the separate `sigstore-cosign-v3` release profile.

ADRs 0104/0105/0115/0159/0161/0163/0200 implement closed browser and federated-proof security profiles. `opaque-random-sha3-384-v1` issues fixed 256-bit OS-CSPRNG bearer values and domain-separates session, login binding, local form, local-user activation, OAuth state, OIDC nonce, CSRF, provider-session and SAML broker-code correlations before SHA3-384. `oidc-code-pkce-s256-v1` uses a 256-bit OS-CSPRNG verifier, mandatory RFC 7636 S256, exact discovery/endpoints/JWKS and an operator-approved explicit asymmetric ID-token JWS allowlist. `saml2-post-xmlsig-oidc-broker-v1` accepts only SAML 2.0 HTTP-POST plus RSA/ECDSA SHA-256/384/512 XML signatures, SHA-2 digests, exclusive canonicalization, exact pinned public signing trust and one-use opaque broker-code handoff; SHA-1, MD5, HMAC, unknown transforms/algorithms and encrypted assertions fail closed. Both paths reuse the immutable SHA3-384 configuration digest and project the same safe federated proof. Algorithms remain provider protocol requirements rather than tenant or browser choices. ADR 0200 adds the production-class intent metadata/custody split under `auth-intent-custody-v1`, but no concrete external custody is approved. Evaluation identity/form-intent/token-custody/proof-recorder/broker adapters remain unavailable to production. Production cannot select them or fall back when a configured provider is unavailable. Future custody encryption/signing algorithms remain deployment-labelled and require concrete adapter qualification before use.

ADR 0113 introduced no password algorithm. ADRs 0114/0116 register and implement `local-password-verification` profile `argon2id-rfc9106-evaluation-v1`: Argon2id with 19 MiB, two iterations, one lane, a fresh 16-byte OS-CSPRNG salt and 32-byte verifier; SHA3-384 is used only for domain-separated non-bearer source/activation/recovery correlation. Migrations 029/030 bind exact parameters, lifecycle states and algorithm label. ADR 0118 composes the existing profiles through browser password/recovery forms and introduces no new algorithm; confirmation comparison stays behind the already registered local-password component. Password change/recovery create a fresh salt and advance credential versions; removal erases verifier material. A successor requires a schema/profile migration and rehash only after successful authentication; fast content digests and reversible encryption remain forbidden. Production cannot select this evaluation adapter, and LDAP/OIDC failures cannot fall back to it. External pepper custody remains an explicit future decision rather than hidden key material.

ADR 0132 separately registers `production-local-password-verification` profile `argon2id-rfc9106-production-v1`: Argon2id with 64 MiB, three iterations, four lanes, a fresh 16-byte OS-CSPRNG salt and 32-byte verifier. SHA3-384 labels immutable blocklist content and provides a domain-separated in-process membership index; candidate index values are temporary, cleared and never exposed or persisted. Exact verifier/policy/blocklist versions are stored for future migration; server-governed successful-authentication rehash is the replacement boundary, with no evaluation fallback. A keyed post-hash/pepper would add a deployment-custody cryptographic use and therefore requires its own profile, ADR, migration and qualification.

ADR 0155 introduces no new algorithm or digest computation. Staged identity proof records an already algorithm-labelled provider-configuration digest and requires the current server profile to use the registered `immutable-content-digest` SHA3-384 issuance algorithm. Unknown, unlabeled or compatibility-only algorithms fail before proof. A digest successor follows the existing `contentdigest` registry migration boundary and must update staged configuration, proof schema and atomic activation together; no tenant, installer or provider payload selects an algorithm.

ADR 0156 reuses the registered `opaque-random-sha3-384-v1` local-activation correlation purpose for installer bootstrap. It adds no algorithm choice: a 256-bit OS-CSPRNG body stays in private installer custody while only the domain-separated SHA3-384 digest persists. A future bootstrap profile replacement must version body issuance, digest persistence, activation matching and installer custody together; there is no compatibility or provider fallback after activation.

ADR 0159 reuses the same registered profile with a distinct `local-user-activation` purpose. The one-use body is returned only to the private provisioning caller; only its SHA3-384 digest persists. Password completion uses the existing production Argon2id profile. A successor correlation profile must migrate invitation issuance, matching, expiry/revocation and receipt validation together without accepting v1 as fallback after retirement.

ADR 0181 registers `directory-identity-protocol` profile `directory-tls-server-auth-v1`; ADR 0182 maps the concrete generic LDAP adapter and disposable test script. The adapter permits only TLS 1.2/1.3 for confidentiality, integrity and exact server/CA authentication. Active Directory still requires a separate adapter with service/user channel-binding evidence. The container gate issues two-day ECDSA P-384 test certificates and SHA-512-crypt verifiers for random disposable passwords; these test-only algorithms are fixed in source, never tenant-selected and deleted with the private temporary directory. There is no plaintext, unknown-version or provider fallback. A successor requires explicit profile/source updates and requalification before activation.

ADR 0184 separately registers `directory-authentication-source-correlation` profile `directory-source-sha3-384-v1`. The private handler derives a SHA3-384 digest from the canonical direct peer address with a fixed directory-test domain separator; callers cannot supply it and raw addresses do not enter directory admission or audit. A successor must use a labelled schema, dual-read only within the bounded throttle window, expire v1 correlations and remove v1 without unlabelled fallback.

ADR 0185 adds no algorithm. Provider-routed LDAP login reuses `directory-tls-server-auth-v1` for the provider channel, `directory-source-sha3-384-v1` for server-derived pre-bind correlation and `opaque-random-sha3-384-v1` for form/session/CSRF values. `RuntimeCapability` selects no algorithm; it is typed deployment authority binding the exact installed runtime to a candidate. Unknown profiles or missing capability close without cryptographic or provider fallback.

ADR 0186 removes go-ldap 3.4.14's optional NTLM/MD4 implementation from PQCScan instead of registering or accepting it. A license-retaining, source-pinned internal subset keeps the reviewed connection/TLS/search machinery but replaces the bind surface with non-empty RFC 4513 simple bind only; unauthenticated, DIGEST-MD5, NTLM/pass-the-hash and GSSAPI implementations and their modules are absent. Offline source, dependency and Linux/Windows symbol gates prevent silent restoration. This adds no product algorithm and changes no `directory-tls-server-auth-v1` selection or migration boundary. A customer asset may still contain NTLM as scanned evidence, but target usage cannot make NTLM a PQCScan authentication algorithm or fallback.

ADR 0188's future CipherPosture rename introduces no algorithm, key or signature-format change, but it changes the external identity bound into Sigstore/Cosign release verification and OCI provenance. `PQC-055` therefore treats the repository/workflow subject as a trust-profile migration: old exact identity becomes bounded verification-only for supported artifacts, new exact identity is staged and independently qualified before issuance, old issuance stops and old verification is eventually retired. Wildcards, redirect trust and rollback reactivation are forbidden. Existing signed artifacts retain their original identity and cannot be reinterpreted under the new brand.

The executable schema-1.1 catalog is authoritative for code coverage and contains the complete compiled-source, reviewed operational-source and migration mapping. `scripts/start-local-web.sh` is registered under `browser-transport`; its evaluation ECDSA P-384/SHA-384 certificate generation is not user-selectable and a successor must migrate through `browser-tls13-x509-v1` rather than silently changing the script.

## Known migration debt

- Workload enrollment schema 1.0.0 names `certificate_sha384` rather than carrying an algorithm-labelled fingerprint. Replacement requires a backward-compatible schema v2, bounded dual publication, dual-read authorization, rollout evidence, and eventual v1 retirement.
- The current cert-manager/Vault evaluation profile requests ECDSA P-384 certificates. The provider-neutral TLS runtime can reload identities and trust, but a successor certificate algorithm still needs an explicit deployment profile, issuer policy, overlap, revocation, and platform qualification.
- GitHub App RS256 and webhook HMAC-SHA-256 are provider-required. PQCScan can replace adapters when GitHub offers a reviewed successor; it cannot invent a non-interoperable algorithm. The AWS KMS imported-RSA adapter changes runtime custody, not the protocol profile, and remains bound to `AppDigestSigner`, exact RS256 and no fallback.
- OCI SHA-256 and Sigstore bundle details are external protocol profiles. A future profile requires dual-publish/dual-admit qualification and no mutable-reference fallback.
- Static bearer-token hashing is evaluation-only and should disappear from production profiles when OIDC/SAML is integrated.
- Provider credential fingerprints are one-way correlation only. A successor uses an algorithm-labelled lifecycle revision, dual-reads unresolved records for at most the provider lifetime, stops v1 issuance, and retires v1 after expiry; no fingerprint can authenticate provider revocation.

These gaps do not permit fallback or tenant selection. They are tracked under `PQC-041`.

## Change procedure

Before adding or replacing cryptography:

1. identify the use case and whether authority is product, provider protocol, deployment, or platform;
2. update the executable registry and source mapping;
3. define the versioned wire/storage/profile identity and compatibility period;
4. define key generation, custody, rotation, revocation, rollback, and destruction behavior;
5. add downgrade, substitution, wrong-key, replay, partial-rollout, and unknown-algorithm tests;
6. retain cloud-free tests and add approved provider/platform qualification where applicable;
7. update ADRs, threat model, traceability, status, validation, TODOs, and the current architecture snapshot; and
8. stop old issuance separately from removing old verification.

No algorithm migration is complete merely because a library supports the new primitive.
