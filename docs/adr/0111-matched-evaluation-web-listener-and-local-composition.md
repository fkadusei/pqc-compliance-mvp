# ADR 0111: Matched evaluation web listener and authenticated local composition

## Status

Accepted for `PQC-047A2`. The `pqcscan-web` command, secure static bundle loader, evaluation governance adapter and local qualification path are implemented in source version 0.50.0. The composition is evaluation-only and locally qualified; production identity, token custody, browser transport custody, trusted-proxy operation, packaging and supported-browser qualification remain open.

## Context

ADRs 0104–0110 provide the React application, strict OIDC/session/BFF contracts, PostgreSQL session metadata, evaluation identity/token-custody adapters, exact dashboard reader, real scanner-to-React qualification, polished presentation and pinned browser harness. They do not provide one executable that serves the built UI and the BFF from the same origin. Operators can inspect fixture Vite pages, but cannot browse PostgreSQL-backed scan data interactively through the real session contract.

The next slice must not solve this by injecting a session, adding a development login button, trusting browser-selected tenant/role headers, returning tokens to the browser or forwarding arbitrary API paths. Local evaluation must execute the existing OIDC authorization-code plus PKCE path, server-side governance resolution, opaque cookie session, PostgreSQL session metadata, memory-only evaluation token custody, exact three-operation BFF reader and control-plane authorization.

## Decision

### One evaluation-only executable

Add `pqcscan-web` with:

- `version`; and
- `run --config FILE`.

Configuration schema `1.0.0` accepts only `mode: evaluation`. Production mode and unknown adapters fail closed rather than falling back. The bounded non-secret JSON file selects exact loopback listener/public origin, static directory, TLS/public trust files, OIDC endpoints/client ID, one control-plane origin, one organization, one authenticated provider-subject mapping, session policy and resource limits.

Secret bodies are never permitted in JSON. The command reads only three fixed operator environment variables: `PQC_WEB_POSTGRES_DSN`, `PQC_WEB_OIDC_CLIENT_SECRET` and `PQC_WEB_CONTROL_PLANE_BEARER`. Configuration cannot choose another environment variable. Values are passed directly to the PostgreSQL, OIDC `SensitiveValue` and evaluation dashboard-reader boundaries, never logged or returned.

### Matched same-origin routing

One HTTPS listener serves:

1. `/auth/*` and `/v1/dashboard/*` through the existing `internal/webbff.Handler`;
2. `/`, `/assets` and exact `/assets/{id}` through one in-memory SPA index;
3. exact built `/assets/{hashed-file}` paths from an immutable startup snapshot; and
4. fixed identifier-free liveness/readiness probes.

Unknown `/auth` or `/v1` paths never fall through to the SPA. Static requests accept GET/HEAD only, reject query/path ambiguity and directory traversal, return fixed media/cache policy and apply strict CSP, frame, referrer, permissions and MIME-sniffing headers. The index is `no-store`; content-addressed assets are immutable-cacheable.

The loader accepts one clean absolute canonical non-symlink root, requires a bounded regular `index.html`, accepts only reviewed Vite asset names/types under `assets/`, rejects every symlink/unexpected file and caps file count, per-file bytes and total bytes. It reads stable file identities into memory at startup, so later filesystem replacement cannot change served content or create a time-of-check/time-of-use escape.

### TLS and outbound transport

The listener is TLS 1.3 only and loopback-only in this slice. It uses a dedicated bounded file-backed `transporttls` browser profile that requires a current server-auth certificate/key exactly valid for the listener host and never requests a browser client certificate. The operator separately installs the issuing public CA into the development browser trust store. Private-key bytes remain inside the TLS custody loader, are zeroed after parsing and never enter configuration, logs, reports or evidence.

OIDC remains exact HTTPS with explicit discovery/authorization/token/JWKS endpoints, explicit asymmetric JWS allowlist and PKCE S256. A pinned public-root HTTP client has no proxy, redirects or unknown OIDC egress. The control-plane reader retains its existing exact-origin/no-redirect/bounded response contract; loopback HTTP is permitted only for evaluation, while optional HTTPS uses exact public roots and server name.

No new browser or result cryptographic algorithm is selected. Browser-facing TLS is registered as an algorithm-labelled deployment use with a replaceable TLS/certificate-provider boundary; provider OIDC algorithms remain governed by the existing `oidc-code-pkce-s256-v1` profile.

### Governance and session authority

Add one evaluation static governance adapter that maps an exact authenticated provider ID, issuer and provider subject to an operator-owned organization, application subject, sorted role set and revocation version. It also re-resolves the exact stored organization/application subject on every session request. The adapter:

- receives authority only from the protected command configuration;
- accepts no tenant/role value from browser, ID-token custom claims, target content or control-plane response;
- supports bounded unique mappings and defensive copies; and
- is construction-locked to evaluation mode.

PostgreSQL remains the session metadata/locator system of record. OIDC access/refresh token bodies remain in the bounded in-process evaluation custody adapter and are lost on restart, which deliberately invalidates practical session continuity. Production cannot select either evaluation adapter.

### Local qualification without an authentication bypass

The automated local profile starts a synthetic TLS OIDC issuer, real `pqcscan-web`, authenticated control-plane API and disposable PostgreSQL. The synthetic issuer performs real discovery, authorization redirect, one-time authorization code, PKCE verification, client authentication, signed ID token, nonce/issuer/audience verification and bounded token response. It is test infrastructure, not a product identity adapter.

The programmatic lifecycle follows the actual login redirects, receives the real Secure `__Host-` session/CSRF cookies, reads PostgreSQL-backed portfolio and typed asset detail through the exact BFF/control-plane path, logs out through CSRF and confirms the revoked session can no longer read. An opt-in configured headless browser independently opens `/auth/login` against the real built React bundle; qualification requires a bounded rendered screenshot and exactly one browser-created active PostgreSQL session. The separately pinned PQC-049A Playwright suite continues to verify UI content, request authority, accessibility and zero-diff presentation. No direct session insert, cookie fabrication or alternate dashboard endpoint is permitted.

The interactive development runbook uses the same executable and requires an operator-supplied standards-compliant OIDC provider. PQCScan does not ship a credential-free local login.

## Alternatives considered

### Add a development login or pre-seeded session

Rejected. It would be an authentication bypass and could drift into production or conceal broken OIDC/session behavior.

### Serve the Vite fixture page and point it at PostgreSQL

Rejected. The browser never connects to PostgreSQL, and fixture mode must remain visibly separate from authenticated data.

### Embed OIDC tokens or an upstream bearer in the frontend build

Rejected. Browser-visible build variables and static assets cannot contain bearer authority.

### Embed the generated UI bytes in Go now

Deferred to `PQC-050`. Loading a bounded immutable startup snapshot proves same-origin composition while preserving fast frontend iteration. The signed matched artifact will later embed or package exact build bytes with SBOM/provenance and compatibility metadata.

### Ship a built-in credential-free synthetic identity provider

Rejected. Test-only synthetic OIDC is useful qualification infrastructure but is not a user authentication control. Interactive use requires an operator-configured OIDC provider.

## Consequences

- Operators gain one locally executable authenticated dashboard over real PostgreSQL-backed scans and existing BFF contracts.
- The composition proves static route isolation, browser TLS, OIDC/session cookies, governance mapping, session revocation and exact dashboard reads together.
- Evaluation OIDC client secret, upstream bearer, PostgreSQL password, memory token custody, file TLS custody and static governance are not production controls.
- A separate production adapter/configuration schema, delegated BFF-to-control-plane identity, durable protected token custody, trusted proxy, signed embedded artifact, HA/upgrade/recovery and live OIDC/SAML qualification remain required.
- No database migration, report/API DTO change, posture/policy change, collector authority or remediation authority is introduced.
