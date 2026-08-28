# PQCScan frontend workspace

This is the locked frontend foundation selected by ADRs 0104–0110. It is a static React application intended to be served by the future matched Go `pqcscan-web` artifact. Local development uses deterministic fixtures; production builds default to the authenticated same-origin repository. The current BFF/control-plane integration remains evaluation-only.

## Boundaries

- The browser never connects to PostgreSQL, holds OAuth/provider tokens, chooses tenant/role/policy/provider authority, runs scans or calculates posture.
- RED, YELLOW, GREEN and GRAY are copied from server DTOs and mapped only to accessible text, symbol and color presentation.
- Native signed scans, imported partial evidence and no evidence remain distinct.
- Asset detail validates and displays only server-projected algorithm summaries and seven reviewed enterprise fields; it never parses raw findings/CBOM/semantic facts or computes algorithm posture.
- Asset-detail 1.2.0 additionally displays typed key-size, estimated-strength, curve, mode, padding, digest, protocol/group/signature, parameter-set, PBKDF2/tag and operation values. `make test-real-scan-dashboard` renders the exact accepted BFF response from a real scanner run; the ordinary Vite page remains synthetic.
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

`PQC-045C` completes the bounded styling pass. `PQC-049A` adds the digest-pinned, no-network local browser runner and separate CI job with nine Chromium tests and five zero-diff Linux baselines. This validates synthetic fixture/same-origin DTO behavior only; complete supported-browser/manual accessibility and real OIDC/BFF/cookie/CSP qualification remain `PQC-049B`, `PQC-047A2`, `PQC-048` and `PQC-050`.
