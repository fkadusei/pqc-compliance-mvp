# ADR 0205: Authenticated gateway profile and matched web packaging

- **Status:** Accepted; implementation built and locally exercised
- **Date:** 2026-09-19
- **Slice:** `PQC-043C2B4D4D`

## Context

ADR 0204 joins both browser planes, restricted PostgreSQL, D2/D3 lifecycle, Vault material custody and supervision behind two direct TLS listeners. The generic BFF contract already named a trusted-proxy mode, but deliberately rejected it because no HTTP adapter established gateway identity independently from browser headers. The frontend and Go BFF also had no single immutable release contract that required their versions to match.

Accepting `X-Forwarded-*`, identity, role or tenant headers from an unauthenticated peer would turn network placement into application authority. Sharing one gateway credential between the public user and private administration planes would weaken the existing separation. Building the UI and BFF as independent artifacts would permit version skew and incomplete rollback.

## Decision

### Gateway transport authority

Extend `internal/webdelivery` with an explicitly separate authenticated-gateway pair and extend `internal/webdirectruntime` with `NewAuthenticatedGateway`. The direct constructor remains direct-only.

Each plane requires:

- TLS 1.3 with `RequireAndVerifyClientCert` and a deployment-owned client CA;
- one fixed gateway ID and exact SPIFFE URI;
- one or two sorted SHA-384 leaf-certificate fingerprints for bounded rotation;
- a distinct gateway ID, SPIFFE URI and fingerprint set from the other plane;
- exactly one `X-Forwarded-Host` matching the configured external origin and one `X-Forwarded-Proto: https`;
- no `Forwarded`, `X-Forwarded-For`, `X-Real-IP`, authorization, organization, user, role or PQCScan identity header.

The listener verifies the client certificate before creating an internal `AuthenticatedGatewayTransport` context value. The BFF trusted-proxy verifier obtains `ProxyID` only from that value. No HTTP header can create it. A missing, unverified, expired, wrong-purpose, wrong-SPIFFE, wrong-fingerprint or cross-plane certificate closes before the BFF. Client IP address is not identity.

The BFF gateway policy must exactly name the one gateway ID for its plane. `NewAuthenticatedGateway` builds the same PostgreSQL, D2/D3, Vault and supervision graph as direct mode, but requires the trusted-proxy policy and authenticated gateway pair. `New` still requires direct mode and cannot silently enter or fall back to gateway mode.

### Matched image release contract

Add one multi-stage `deploy/web/Dockerfile` and tag-only release workflow:

- exact pinned Node 24, Go 1.26.6 and Alpine base image digests;
- `npm ci --ignore-scripts` and the production React build in the build stage only;
- static Go cross-build for Linux AMD64/ARM64;
- one non-root final image containing only the Go executable, hashed dashboard assets, CA bundle and a safe matched-version manifest;
- build failure unless frontend and backend versions are identical;
- SBOM and maximum provenance plus keyless Cosign v3 signing over the immutable OCI digest;
- exact repository, workflow, tag, source revision, `web` role and `matched-v1` bundle claims;
- an independent verifier that rejects mutable tags and role/repository substitution.

The image defaults to `version`, not an evaluation or partially configured server. A deployment must deliberately supply an approved runtime command/profile. This slice does not invent a secret-bearing JSON configuration or silently convert the evaluation `pqcscan-web` command into a production runtime.

## Data, authority and failure behavior

No schema or persistence change is introduced. Gateway identity contains only the fixed gateway ID, SPIFFE URI and public-certificate SHA-384 fingerprint. It is request-local and is not tenant, actor, role or policy authority. Tenant and human authority still come from authenticated governance/session state.

Gateway authentication, host/scheme validation, database preflight, Vault readiness, provider validation or either plane failing closes the affected request/runtime. There is no direct bypass, alternate certificate, forwarded-header, managed-local, provider or custody fallback.

The release workflow receives only GitHub's ephemeral token and OIDC identity. It has no signing private key. The image contains no configuration, database credential, provider secret, Vault token, TLS private-key body or customer data.

## Crypto agility

This slice adds no tenant-selected algorithm. `browser-tls13-x509-v1` is extended with an explicit X.509 client-certificate role and SHA-384 gateway leaf fingerprint bound to peer schema 1.0.0; artifact identity and signing use `sigstore-cosign-v3` with OCI SHA-256. Each profile retains its versioned replacement boundary and migration plan. Unknown or changed profiles fail closed.

## Consequences and limitations

Unit/race tests cover gateway-policy/context validation, missing/substituted identity, forwarded and identity-header attacks, exact SPIFFE/purpose/fingerprint checks, plane credential separation and direct/gateway constructor confusion. A real TLS 1.3 listener test proves the exact public gateway client certificate succeeds while no certificate and the private-plane certificate fail. The matched Linux ARM64 image builds locally, runs as UID/GID 65532, reports version `0.100.0` and contains a same-version React/Go manifest and static entry point.

This is built and locally exercised, not production qualified. No protected release tag has published or independently verified the web image. No live enterprise gateway, native browser, real Vault/IdP, HA/load/upgrade/rollback or customer deployment is qualified. The current executable still lacks the reviewed production configuration/source loader needed to construct D4C/D4D from deployment custody. `PQC-043C2B4E` owns live provider and exact deployment-profile qualification; `PQC-050` retains full release, browser, upgrade and disaster-recovery qualification.
