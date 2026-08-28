# ADR 0106: Locked frontend workspace and generated browser contract

## Status

Accepted and built for `PQC-045A`. The workspace, synthetic overview, generated API types, accessible primitives, Storybook catalog and cloud-free tests are built. ADR 0107 extends this foundation through mock/live repositories and a locally qualified evaluation BFF/control-plane/PostgreSQL read path; ADR 0110 adds the first pinned synthetic Chromium/axe/request/visual harness. The browser application remains evaluation-only because no deployable matched BFF, approved identity/delegation profile or complete browser/manual-accessibility qualification exists.

## Context

ADR 0104 selected a static React/TypeScript/Vite application behind a Go BFF. ADR 0105 locally qualified the first evaluation OIDC/BFF session path. PQCScan still had no browser workspace, checked-in OpenAPI contract, generated client, owned design tokens, reusable accessible primitives, deterministic fixtures or frontend CI gate.

The first frontend slice must be recognizable and useful for design/test iteration without silently becoming posture authority or weakening the BFF boundary. Dependency installation must be deterministic and supply-chain constrained. The build must remain portable to the future signed Go-BFF/static-asset artifact and must not introduce an independent cloud hosting/runtime contract.

## Decision

### Workspace and toolchain

Create an npm workspace under `web/` with one dashboard application and separately owned packages for API client, design tokens, UI primitives, presentation policy and deterministic fixtures.

- Node.js `24.19.0` and npm `11.17.0` are build/test tools only.
- The application is locked to React `19.2.8`, React DOM `19.2.8`, TypeScript `6.0.3`, Vite `8.1.5`, React Router `7.18.2`, React Aria Components `1.20.0`, TanStack Query `5.102.6` and TanStack Table `9.2.3`.
- Every direct, development and peer dependency is an exact patch version. npm engine enforcement, exact-save behavior and lifecycle-script suppression are repository policy. The version-3 lockfile and integrity values are committed.
- Node/npm are absent from the production runtime. No Sites/Cloudflare plugin, deployment resource or external hosting is introduced; the matched `pqcscan-web` artifact remains `PQC-050` work.

### OpenAPI and client boundary

`docs/openapi/dashboard-bff.openapi.json` is the first checked-in OpenAPI 3.1 browser contract. ADR 0107 extends it through current-session/logout and bounded portfolio-summary, asset-list and asset-detail operations. It uses the existing authoritative dashboard JSON schemas for asset page/detail and drift-checks duplicated summary version/required fields.

`openapi-typescript` generates immutable TypeScript types into `@pqcscan/api-client`; `openapi-fetch` creates a same-origin cookie client. The client derives its base from the browser origin, sends `credentials: same-origin`, and constructs no bearer or authorization header.

The application is type-checked by TypeScript 6.0.3. `openapi-typescript` 7.13.0 currently declares TypeScript 5.x peer support, so the generator is isolated inside the API-client workspace with TypeScript 5.9.3. No peer override, forced install or downgrade of application type-checking is permitted. This compatibility exception must be removed when the generator declares and passes TypeScript 6 support.

### Presentation authority

`@pqcscan/frontend-policy` maps only the four server statuses to accessible text, symbol and semantic tone. Unknown status or evidence source throws a closed error. It has no score, threshold, policy engine or status-conversion API.

The initial overview renders deterministic synthetic server-shaped counts and representative assets. It keeps PQC, classical and standards decisions separate, shows native/import/no-evidence provenance, and states that the organization and evidence are synthetic. Percentages are presentation derived from an exact provided total; they do not create or alter posture.

### Design system and accessibility

`@pqcscan/design-tokens` owns versioned semantic light, dark and high-contrast tokens through CSS custom properties and cascade layers. `@pqcscan/ui` starts with React Aria buttons, status badges and surfaces. Status always includes text and symbol in addition to color. The shell provides landmarks, headings, a skip link, semantic tables, reduced-motion behavior, responsive layouts and an in-memory theme toggle. No preference or evidence is persisted yet.

Storybook 10.5.10 documents the dashboard and primitive gallery with the accessibility addon. Storybook is development output only and is not shipped as the customer dashboard.

### Browser and supply-chain closure

Automated boundary checks reject production-source use of target-controlled HTML, browser authorization headers, browser persistence, IndexedDB, service workers, dynamic code execution, secret-like `VITE_*` configuration and remote runtime assets. They also require exact dependency versions, safe npm configuration, generated-client provenance and OpenAPI/JSON-schema binding.

CI installs with `npm ci` under Node 24, checks generated-client drift, type-checks, runs unit/component/contract tests, runs authority/dependency guards, builds the dashboard and Storybook, and audits production dependencies. The application contains no OAuth/provider token, private evidence, owner email or live customer record.

## Alternatives considered

### Build the live portfolio immediately

Rejected. A locked contract, component boundary, deterministic fixtures and test system are required before live data integration so UI mistakes cannot become tenant or posture authority.

### Allow floating dependency ranges

Rejected because patch drift would change code and types without review and undermine reproducible security testing.

### Force the OpenAPI generator to accept TypeScript 6

Rejected. A peer-dependency override would hide an unsupported combination. Isolating its supported compiler preserves the application’s TypeScript 6 boundary.

### Add a Sites or other cloud-specific runtime

Rejected for this product slice. It would conflict with the accepted same-origin Go BFF, air-gap portability and matched-artifact deployment plan.

### Persist theme or dashboard data in browser storage now

Rejected. No persistence is needed for the first scaffold; future device-only preferences remain separately bounded, and portfolio/evidence persistence stays prohibited.

## Consequences

- PQCScan now has a reproducible, accessible and recognizable frontend foundation that can evolve without changing backend authority.
- The OpenAPI contract becomes a reviewed compatibility boundary and generated output is drift-tested.
- The shell is built and cloud-free tested but remains evaluation-only; it does not qualify live tenant data, authentication, browser security, accessibility conformance or deployment packaging.
- ADR 0107 uses the seam for mocked then authenticated same-origin portfolio/detail reads without redesigning the workspace.
- The isolated TypeScript 5.9 generator compatibility boundary is explicit technical debt and cannot spread into application compilation.

No new PQCScan product cryptographic algorithm or key-custody boundary is introduced.
