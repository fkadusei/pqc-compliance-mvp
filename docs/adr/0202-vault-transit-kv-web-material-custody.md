# ADR 0202: Vault Transit and KV v2 web material custody

- **Status:** Accepted; adapter built and cloud-free tested
- **Date:** 2026-09-14
- **Slice:** `PQC-043C2B4D4A`

## Context

ADRs 0200 and 0201 separate safe forced-RLS PostgreSQL lifecycle metadata from confidential browser authentication material. Their production coordinators deliberately accept only provider-neutral custody interfaces, but they were exercised with in-process test implementations. A deployable profile needs a concrete adapter that survives BFF replica or process loss without putting OIDC nonce, PKCE verifier, access-token or refresh-token bodies in PostgreSQL, browser-readable storage, files, logs or configuration.

The adapter must remain usable for cloud, on-premises and air-gapped deployments. It cannot require one cloud KMS, grant Vault tenant or browser authority, accept provider-selected paths, or hide an algorithm choice. It also cannot treat encrypted material in the primary database as an equivalent boundary.

## Decision

Add `internal/materialcustody/vaulttransitkv` as one concrete production-class implementation of both `AuthenticationIntentMaterialCustody` and `SessionTokenMaterialCustody`.

One deployment-owned configuration fixes the HTTPS Vault origin, certificate-auth mount and role, exact sorted token-policy set, Transit mount and key, KV v2 mount and path prefix, request bounds and token-refresh margin. No browser, provider response, tenant field or opaque reference can select a mount, role, policy, Transit key, KV prefix, algorithm or server. A static Vault token is not a configuration option. The caller supplies the reviewed TLS 1.3 client transport; Vault's certificate-auth endpoint must issue one service token with the exact configured policy set and a 60-to-3,600-second lease, retained in a zeroed in-memory byte slice. Redirects, ambient plaintext transport, over-broad/substituted token policy, unbounded responses and raw provider errors close.

`Preflight` is mandatory before any material operation. It verifies that the Transit key is exactly non-derived, non-exportable, non-backupable, non-deletable `aes256-gcm96` with encryption and decryption support. It also verifies KV v2 is create-and-swap required with exactly one retained version. The successful profile assertion expires after a deployment-configured 5-second to 5-minute bound; material operations fail closed once stale even if an external supervisor has stopped. Missing, changed, unknown or unavailable profile state closes adapter readiness. ADR 0203 now supplies repeated no-listener preflight and D2/D3 reconciliation supervision.

For each write, the adapter serializes the minimum confidential material in a versioned bounded envelope. A separate canonical versioned authority includes the exact organization, user or administration plane, browser origin, provider, reference/version and every D2 intent or D3 session/token-profile binding. Vault Transit encrypts the material with that authority as AEAD additional authenticated data. KV v2 receives only schema/profile/purpose, the safe base64 authority and Vault ciphertext. Create uses `cas=0`; an existing path conflicts rather than overwriting material.

Reads recompute and compare the exact authority before Transit decryption. Session `Validate` also decrypts and validates the bounded token envelope, so a syntactically valid but unusable ciphertext cannot keep a session apparently healthy. Session `Load` repeats token type, sorted scopes and expiry validation. Delete first verifies exact authority and then permanently deletes KV metadata and every version. D2 `Take` reads and authority-checks, permanently deletes KV state, then decrypts and returns material. This ordering is intentionally at-most-once: interruption after deletion may lose the one-use callback material, but it cannot replay it. PostgreSQL's prior exclusive claim records and safely reconciles that closed failure.

The adapter has no list, arbitrary read, arbitrary decrypt, export, restore, fallback or path-discovery method. KV metadata deletion does not delete the deployment Transit key. Transit-key lifecycle remains an operator-controlled deployment concern.

Official protocol references:

- [Vault Transit encrypt/decrypt API](https://developer.hashicorp.com/vault/api-docs/secret/transit)
- [Vault KV v2 API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2)
- [Vault TLS certificate authentication API](https://developer.hashicorp.com/vault/api-docs/auth/cert)

## Stored and prohibited data

Vault KV v2 stores only the versioned safe authority and Vault ciphertext. Vault audit may observe fixed mount/key/path, certificate-auth identity and ciphertext operations according to the operator's audit policy. PostgreSQL retains only the already-approved D2/D3 safe lifecycle records and opaque references.

PQCScan configuration, PostgreSQL, UI, logs, errors and audit never receive nonce bodies, PKCE verifiers, access/refresh/ID tokens, authorization codes, SAML assertions, static Vault tokens, client secrets, passwords or private-key bodies. Confidential material necessarily exists transiently in the BFF process and the Vault Transit request boundary; byte buffers are bounded and zeroed after use, while Go/provider interfaces still impose best-effort rather than provable memory erasure.

## Crypto agility

Register `vault-web-material-custody` profile `vault-transit-aes256-gcm96-kvv2-v1`. The profile explicitly labels TLS 1.3, X.509 certificate authentication, AES-256-GCM with 96-bit nonce through Vault Transit, and KV v2 CAS retention. It is deployment-selected and never tenant-, target-, browser- or provider-selected.

A successor adapter must receive a new profile. New writes stop on v1 before bounded active sessions are rewrapped or forced through reauthentication and one-use intents drain. Only explicitly labelled compatibility may read v1 during that bound. After validation, the successor activates, old KV metadata is verified absent, and the old Vault role/key policy is revoked. Unknown algorithms or profiles and development/file fallback remain prohibited.

## Consequences and limitations

Cloud-free race tests exercise preflight, certificate-auth token caching/invalidation, exact Transit AAD, ciphertext-only KV writes, create-only concurrency, D2 at-most-once take, D3 validation/load/delete, process reconstruction, authority/ciphertext substitution, expiry, strict paths/configuration and raw-error closure.

This slice does not claim live Vault, TLS-certificate lifecycle, Vault policy/audit/HA/backup/restore/upgrade, browser listener, authenticated gateway, provider or production qualification. ADR 0203 now supplies the cloud-free supervisor contract. D4C must join that ready boundary to D1 direct listeners; D4D retains the explicit authenticated-gateway profile and signed packaging. B4E retains live-provider and live-Vault outage/HA/load/rollover/revocation evidence and independent approval.
