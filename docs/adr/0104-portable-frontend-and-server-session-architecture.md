# ADR 0104: Portable frontend and server-session architecture

## Status

Accepted as the architecture for `PQC-042` and the governing input to `PQC-043` through `PQC-050`.

This ADR began as a decision, not an implementation or production-qualification claim. `PQC-043A` builds the provider-neutral `internal/webaccess` contract; `PQC-043B1/B2` plus ADR 0105 locally qualify forced-RLS safe session/CSRF metadata and the first strict OIDC code/PKCE/JWKS BFF handler; `PQC-045A` plus ADR 0106 build the locked frontend foundation; `PQC-045B` plus ADR 0107 locally qualify evaluation session-to-BFF-to-control-plane/PostgreSQL portfolio/detail reads; `PQC-049A` plus ADR 0110 build the pinned browser harness; and `PQC-047A2` plus ADR 0111 locally qualify the evaluation listener/static React/OIDC/session/BFF composition. No production live-tenant frontend, signed BFF image, delegated production identity/client-auth custody, durable production intent/token custody, trusted-proxy HTTP adapter, complete supported-browser/manual accessibility qualification or production gateway integration is qualified yet.

## Context

PQCScan now has locally qualified, bounded, tenant-scoped dashboard read APIs under ADR 0103. The next product boundary is a polished organization web experience for defense, financial, SaaS, dedicated, BYOC, on-premises and air-gapped deployments.

The browser must never become an authority for tenant, actor, role, policy, scan target, provider credential, readiness posture or remediation. It must not retain provider/OIDC tokens, private evidence or a tenant portfolio in persistent browser storage. The product also cannot require a public cloud, CDN, third-party analytics service or production Node.js runtime.

The architecture must support accessible dense analyst workflows, controlled executive views, replaceable presentation technology, safe organization branding, API gateways, enterprise OIDC and SAML 2.0, signed reproducible delivery, frontend/backend compatibility and future expansion without runtime remote-code loading.

## Decision

### Application and build stack

The first frontend uses:

- React 19.2 for presentation composition.
- TypeScript 6.0 with `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitReturns`, `noFallthroughCasesInSwitch`, isolated modules and no unchecked `any` escape policy.
- Vite 8.1 for development and a static production build.
- Node.js 24 LTS and its pinned npm toolchain for development, tests and builds only. Node.js is absent from the production runtime.
- React Router 7 for browser routing. Routes are presentation conveniences and never authorization checks.
- An npm workspace with an exact lockfile, exact toolchain manifest, dependency allowlist, license/vulnerability policy, reproducible install and build, SBOM, provenance and signed release artifact.

Major/minor upgrades are deliberate reviewed changes with compatibility, security, accessibility and rollback evidence. Production builds never float to `latest`.

### Production runtime and BFF

One future `pqcscan-web` Go executable and image will:

1. serve the hashed static frontend assets;
2. implement the browser Backend-for-Frontend (BFF) and confidential OAuth client;
3. establish and rotate opaque cookie-based server sessions;
4. proxy only an allowlisted set of PQCScan API paths; and
5. apply security headers, cache policy, host/proxy validation and frontend/API compatibility checks.

The browser calls only the same-origin BFF. It never receives OAuth access/refresh tokens and never calls the control-plane API using a bearer token. This follows the IETF browser-application BFF model, in which the BFF holds tokens and forwards resource requests: <https://datatracker.ietf.org/doc/draft-ietf-oauth-browser-based-apps/27/>.

`pqcscan-web` is separately testable and replaceable from the React application and the control-plane API. It does not calculate posture, expand tenant authority or become a general forward proxy.

### User session and token custody contract

The production session contract is server-side:

- The cookie contains only an opaque session identifier, never identity-provider tokens or PQCScan evidence.
- The cookie uses a `__Host-` name, `Secure`, `HttpOnly`, path `/`, no `Domain`, the strictest workable `SameSite` policy, bounded lifetime and rotation after authentication or privilege change.
- OIDC login uses authorization code plus PKCE, exact issuer/audience/client/redirect allowlists, state and nonce, no implicit flow, and closed callback errors.
- PostgreSQL is the first session-metadata store through a provider-neutral `SessionStore` interface. The stored session key is a server-selected digest/correlation value, not the bearer cookie value.
- Access/refresh token bodies use a separate provider-neutral `SessionTokenCustody` boundary. Production custody must be explicitly configured and qualified; an unavailable configured provider cannot fall back to evaluation custody.
- The future session digest, token protection, state/nonce and CSRF cryptographic uses must be registered in `internal/cryptoagility` before implementation. Algorithms are server-selected and version-labelled, never tenant- or browser-selected.
- Session metadata binds authenticated organization, subject, effective roles, identity-provider session, issue/last-use/absolute expiry, authentication strength, revocation version and audit correlation. It contains no private evidence.
- Logout, identity-provider back-channel/front-channel logout where supported, administrator revocation, user disablement and role/organization change close affected sessions.
- Evaluation memory/file adapters are explicit and cannot support a production-qualified claim.

The provider-neutral session/custody interfaces and browser correlation cryptographic profile are built under `PQC-043A`. Session persistence, custody adapters, database schema/migrations, OIDC/SAML providers and live identity qualification remain under `PQC-043B` and later slices.

### OIDC, SAML 2.0 and directory integration

PQCScan is OIDC-native at its application boundary. Organizations using SAML 2.0 should normally federate through their approved identity broker, which presents OIDC to PQCScan. A direct SAML adapter may be added behind the same provider-neutral identity contract only when a customer cannot broker SAML; it must not change session, tenant or role semantics.

Identity-provider claims are inputs to authenticated governance resolution, not direct authority. PQCScan resolves organization membership, effective roles, revocation and owner-directory context server-side. SCIM or other directory provisioning is a later independently authorized adapter; just-in-time login cannot silently grant administrative authority.

### API gateway and route classes

PQCScan is API-gateway compatible and gateway-neutral. A customer may place a WAF, reverse proxy, Kubernetes Gateway/Ingress or managed/on-premises API gateway in front of `pqcscan-web` and machine APIs.

Three route classes remain distinct:

1. Browser routes: gateway to `pqcscan-web` BFF to control plane.
2. Approved automation/integration routes: gateway to OAuth/mTLS machine API, never a browser session.
3. Worker/collector/broker routes: private network and mTLS workload API, not ordinary public browser routes.

The deployment contract fixes trusted proxy identities/networks, forwarded header allowlists, incoming identity-header removal, host/scheme validation, route-specific body/rate/timeout limits, cache policy, health endpoints and correlation IDs. `X-Organization-ID`, `X-User-ID` or role headers supplied by an untrusted client never become authority. The control-plane API remains the final tenant, role and business-authority enforcement point.

### Generated API client and state boundaries

OpenAPI means the vendor-neutral HTTP API description standard, not OpenAI. PQCScan has no required AI-provider dependency.

- A checked-in OpenAPI 3.1 contract describes browser-accessible BFF/API operations and stable error bodies.
- `openapi-typescript` plus `openapi-fetch` initially generate the TypeScript client. These tools are replaceable; the OpenAPI contract is authoritative.
- Generated output is never manually edited. CI rejects contract/client drift.
- TanStack Query owns bounded remote server state, cancellation, deduplication and cursor continuation.
- TanStack Table owns headless table interaction only. Filtering, sorting and pagination remain server-side unless an explicitly bounded DTO is documented otherwise.
- URL query state owns shareable non-sensitive filters. React component/context state owns ephemeral UI behavior. No general global state framework is added without demonstrated need.
- The browser never recomputes RED/YELLOW/GREEN/GRAY, portfolio totals, coverage, evidence trust or native/import equivalence.

### Design system and visual architecture

PQCScan owns its visual language through a separate design-system boundary:

- React Aria Components provide accessible interaction primitives without imposing a vendor design.
- CSS custom properties, cascade layers and CSS Modules implement versioned design tokens and component styles. Tailwind or tenant-provided CSS is not the design-system authority.
- Storybook documents and exercises every reusable state: default, hover, focus, disabled, loading, empty, error, partial, stale and high contrast.
- TanStack Table supplies headless table behavior while PQCScan owns semantic HTML and accessible markup.
- Charts are optional presentation adapters and always have a text/table equivalent. A chart cannot calculate posture.
- Light, dark and high-contrast modes are built from the same semantic tokens. Color is never the only status signal.

The presentation is a restrained enterprise security command center: neutral slate/navy surfaces, locally bundled typography/icons, clear hierarchy, optional dense tables, accessible status text/icons, explicit PQC/classical/standards dimensions, coverage, evidence time and native/import provenance.

### Roles and information architecture

The initial governed role vocabulary is:

| Role | Intended presentation scope |
|---|---|
| Organization administrator | Organization configuration, identities, policies, schedules, integrations and all governed assets |
| Security analyst | Portfolio, findings, CBOM, history, evidence provenance and relationships |
| Auditor | Read-only posture, policy/evidence versions, provenance and minimized audit |
| Asset owner | Assigned assets and their authorized findings/context |
| Platform operator | Collector/worker/job health and failures without policy or posture authority |
| Executive/board viewer | Minimized aggregates and trends without private technical evidence |

This table guides API work; it does not grant these roles today. Route visibility is convenience only. Every data response and mutation requires server-side role enforcement and forced RLS.

The planned navigation groups are Overview, Assets, Operations and Governance. Asset detail contains Overview, Findings, CBOM, History, Relationships and Evidence Provenance. Administration and mutation views remain unavailable until their APIs and role contracts are implemented.

### Safe branding, localization and time

- Organization branding is limited to allowlisted design tokens, bounded organization name and sanitized locally served logo. No arbitrary CSS, JavaScript, HTML, remote font or remote asset URL is accepted.
- All user-facing text begins in message catalogs using ICU-compatible formatting. Dates/numbers are locale aware; storage/API times remain UTC and the chosen user/organization timezone is explicit.
- The layout and component contracts must permit future right-to-left presentation and Unicode names.
- English is the first shipped language; internationalization readiness is part of the first scaffold rather than a retrofit.

### Browser, cache and offline policy

The supported baseline is current and previous major Chrome, Edge, Firefox and Safari plus current Firefox ESR. Defense/customer locked-browser profiles require separate compatibility qualification.

The application is desktop-first for analyst/administrator work, tablet-capable for read workflows, and phone-capable for summaries and future approvals. Dense analysis is not promised on a phone.

PQCScan is not initially a Progressive Web App:

- no service worker;
- no offline evidence/portfolio cache;
- no asset data in local storage or IndexedDB;
- authenticated API and HTML entry responses use `Cache-Control: no-store`;
- content-addressed JavaScript/CSS/font/icon assets may be immutable-cached; and
- only non-sensitive preferences such as theme/density may use browser storage.

### Security baseline

The future artifact must pass:

- strict CSP without `unsafe-eval`, with `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, bounded `connect-src`, and no third-party script/font requirement;
- contextual framework escaping plus Trusted Types where supported; no target-controlled HTML or unreviewed Markdown rendering;
- CSRF defense on every cookie-authenticated mutation, exact redirect/host allowlists, session-fixation and open-redirect denial;
- XSS/private-evidence canaries, dependency integrity/allowlist, lockfile/reproducibility, SBOM/provenance and signed immutable packages;
- privacy-safe errors and telemetry with no asset names, findings, owner email, evidence IDs, provider content, tokens or DOM/session replay; and
- no browser export construction or attachment of private evidence. Governed exports remain server operations.

OWASP recommends strict CSP as defense in depth: <https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html>.

### Accessibility and quality

WCAG 2.2 AA applies to complete responsive pages, not only components: <https://www.w3.org/TR/WCAG22/>. Keyboard, screen reader, visible focus, zoom/reflow, reduced motion, target size, non-drag alternatives and accessible authentication are release requirements.

The test system uses Vitest and Testing Library for unit/component behavior, Storybook for component states and accessibility checks, Mock Service Worker for deterministic API fixtures, and Playwright plus axe-core for real-browser, session, role, CSRF, XSS, accessibility, responsive and visual-regression flows. ADR 0110 implements the first exact-version Chromium/axe/synthetic same-origin subset with a pinned Linux container and zero-diff baselines. Automated accessibility checks do not replace manual assessment and inclusive user testing.

### Module and repository boundaries

The initial workspace is:

```text
web/
├── apps/
│   └── dashboard/
├── packages/
│   ├── api-client/
│   ├── design-tokens/
│   ├── ui/
│   ├── test-fixtures/
│   └── frontend-policy/
└── tooling/
```

`frontend-policy` contains presentation mappings such as accessible server-status labels/icons; it is not a compliance or cryptographic policy engine. Product features are separately owned modules for portfolio, assets, findings, CBOM, history, relationships, audit, scans, policies and administration.

Runtime remote modules, remote micro-frontends, tenant-uploaded components, arbitrary CSS/HTML/JavaScript and runtime package installation are prohibited. Future extensions use versioned APIs and reviewed, signed, build-time modules.

### Packaging, compatibility and observability

- One matched `pqcscan-web` artifact contains Go BFF plus static assets; Node/npm are build-only.
- The same artifact supports SaaS, dedicated, BYOC, on-premises and air-gapped profiles. Correctness requires no public internet, external CDN, remote font, telemetry vendor or cloud identity provider.
- Runtime configuration is a strict non-secret server contract. Secrets/tokens are never compiled into `VITE_*` or other browser-visible variables.
- UI and BFF ship/rollback together. The BFF checks its generated client/API compatibility before serving the app. Incompatible versions fail to a controlled upgrade page rather than partial rendering.
- Hashed assets have immutable names; stale entry HTML cannot indefinitely run against an incompatible API.
- Privacy-safe observability is provider-neutral and optional: route template, duration, closed error code, build version and request correlation only. No DOM/session replay or customer evidence.
- Production-scale query plans, bundle/interaction/memory budgets, slow-network behavior, HA session recovery, upgrade/rollback and air-gap installation require retained qualification evidence under `PQC-049`/`PQC-050`.

## Alternatives considered

### Next.js with a Node.js production runtime

Rejected for the core authenticated dashboard. It offers integrated SSR and server routing but adds a Node production runtime, server/client rendering and multi-instance cache coordination that do not materially benefit a private administrative product. Static export would lose the BFF/session features that motivate Next.js. It remains a possible independent choice for a future public marketing/documentation site.

### Angular

Not selected as the primary implementation. Angular offers strong enterprise conventions and built-in security behavior, but imposes a larger framework boundary and more opinionated design/runtime structure than the selected static React plus Go BFF approach. A customer-specific Angular client can still consume the same OpenAPI contract.

### Vue, SvelteKit or another SPA framework

Not selected for the first implementation because React currently offers the broadest enterprise staffing, accessibility and headless-data ecosystem for this product. The API/design-token/BFF separation prevents React from becoming backend or policy authority.

### Browser-held OAuth tokens

Rejected. Local/session storage bearer tokens increase the impact of browser compromise and conflict with the required BFF boundary.

### Runtime micro-frontends or tenant plugins

Rejected for the initial product because remote code loading expands XSS, provenance, version-skew and air-gap supply-chain risks. Compile-time feature modules provide sufficient modularity.

### Pre-styled vendor design system as product authority

Rejected. It would accelerate initial screens but constrain PQCScan branding, semantic status behavior and future replacement. Accessible headless primitives plus owned tokens preserve control.

### Redis as the initial session store

Rejected until demonstrated need. PostgreSQL remains the first hosted system of record under the project charter. The `SessionStore` interface preserves a later adapter if load/latency evidence justifies it.

## Consequences

- The production runtime remains small, Go-based, portable and air-gap compatible.
- The browser receives a modern React experience without receiving OAuth tokens or posture authority.
- The team owns more design-system work than with a pre-styled component suite, but gains brand, accessibility and replacement control.
- A secure session/custody service contract, OpenAPI publication and gateway integration must precede production frontend integration.
- SAML customers normally require an approved identity broker; direct SAML is an optional separately qualified adapter.
- No runtime plugin marketplace is created.
- The decision introduces planned JavaScript build dependencies, but no dependency or executable code is added by this ADR.

## Implementation order

1. `PQC-043A`: strict provider-neutral BFF/session/gateway contracts, threat model, crypto-agility registrations and cloud-free tests.
2. `PQC-043B`: PostgreSQL session metadata, OIDC adapter, custody seam, logout/revocation and local qualification. The `B1/B2` evaluation path is complete under ADR 0105; production adapters/qualification remain separate.
3. `PQC-045A`: locked frontend workspace, OpenAPI generation, design tokens, React Aria primitives, deterministic fixtures and Storybook. Built/cloud-free tested under ADR 0106; authenticated data remains next.
4. `PQC-045B`: read-only portfolio and asset detail against mock then real authenticated APIs. Locally qualified under ADR 0107 with evaluation identities; production delegated identity remains open.
5. `PQC-047`–`PQC-050`: provenance/context, security gates, complete test system, signed multi-profile packaging and live qualification.

Each slice must keep source version, schemas, status, traceability, threats, TODOs, validation evidence and current architecture synchronized. No planned contract is called built before executable tests exist.
