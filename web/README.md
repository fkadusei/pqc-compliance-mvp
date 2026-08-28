# PQCScan frontend workspace

This is the locked frontend foundation selected by ADRs 0104–0113. It is a static React application served locally by evaluation-only `pqcscan-web`; future production uses a signed matched artifact. Local Vite development uses deterministic fixtures, while production builds default to the authenticated same-origin repository.

## Boundaries

- The browser never connects to PostgreSQL, holds OAuth/provider tokens, chooses tenant/role/policy/provider authority, runs scans or calculates posture.
- RED, YELLOW, GREEN and GRAY are copied from server DTOs and mapped only to accessible text, symbol and color presentation.
- Native signed scans, imported partial evidence and no evidence remain distinct.
- Asset detail validates and displays only server-projected algorithm summaries and seven reviewed enterprise fields; it never parses raw findings/CBOM/semantic facts or computes algorithm posture.
- Asset-detail 1.2.0 additionally displays typed key-size, estimated-strength, curve, mode, padding, digest, protocol/group/signature, parameter-set, PBKDF2/tag and operation values. `make test-real-scan-dashboard` renders the exact accepted BFF response from a real scanner run; the ordinary Vite page remains synthetic.
- History and relationships are separate paginated reads. React displays immutable evidence summaries, server-authored equivalence/change meaning and current direct one-hop relationship labels only; it never compares reports, derives acquisition equivalence, accepts relationship attributes or traverses recursively.
- No target-controlled HTML, remote modules/assets, service worker, evidence cache, persistent portfolio storage or browser authorization header is allowed.
- Missing evidence remains a separate state and is never converted into GRAY by the browser.
- Production Node.js is not introduced. Node 24 and npm 11 are build/test tools only.

## Workspace

- `apps/dashboard`: responsive dashboard shell and Storybook configuration.
- `packages/api-client`: checked-in OpenAPI-generated types and same-origin cookie client.
- `packages/design-tokens`: versioned light, dark and high-contrast semantic tokens.
- `packages/ui`: React Aria-based accessible primitives.
- `packages/frontend-policy`: presentation mappings only, never compliance decisions.
- `packages/test-fixtures`: deterministic synthetic server responses.
- `tooling`: dependency and browser-authority drift checks.
- `e2e`: pinned synthetic Playwright/axe/request-boundary/responsive/visual browser harness.

The application is type-checked by TypeScript 6.0.3. The isolated OpenAPI generator currently uses TypeScript 5.9.3 because `openapi-typescript` 7.13.0 has not declared TypeScript 6 peer compatibility; generated output is checked into the repository and drift-checked. No peer-dependency override is used.

`PQC-045C` completes the bounded styling pass. `PQC-049A` adds the digest-pinned, no-network local browser runner and separate CI job; `PQC-047B` extends it to ten Chromium tests covering separately authorized history/comparison and direct relationships. Complete supported-browser/manual accessibility and production OIDC/custody/proxy qualification remain `PQC-049B`, `PQC-048` and `PQC-050`.

`PQC-047A2` adds the first executable same-origin composition. `make build-web` creates `bin/pqcscan-web` plus the real Vite output. The command requires real OIDC/PKCE, TLS 1.3, PostgreSQL session metadata and an exact control-plane reader; it provides no authentication bypass. See `docs/LOCAL_WEB_DASHBOARD.md`. Production identity/custody/proxy and signed packaging remain `PQC-049B`/`PQC-050`.

There is no executable administration page today. ADR 0113 and `docs/ADMINISTRATION_ARCHITECTURE.md` define the future domain-specific admin modules, platform-versus-organization roles, explicit local-evaluation versus production enterprise identity profiles, installer bootstrap, secret-reference-only fields, idempotent expected-version mutation rules and ordered `PQC-043C`/`PQC-046`/`PQC-047C` implementation slices. No generic settings proxy or secret-management UI is permitted.

Source 0.53.1 adds and real-browser-qualifies `PQC-043C1B` as minimal server-rendered local activation/login forms behind the Go BFF. Credential forms use `Referrer-Policy: same-origin` so browser POST Origin remains exact; other responses retain `no-referrer`. Password and activation handling remains outside React; successful local authentication enters the same opaque-cookie/session boundary. The React application still has no administration page or local account-management UI, and production/default same-origin behavior remains unchanged.
