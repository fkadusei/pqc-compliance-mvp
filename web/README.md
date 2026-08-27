# PQCScan frontend workspace

This is the locked `PQC-045A` presentation foundation selected by ADR 0104. It is a static React application intended to be served by the future matched Go `pqcscan-web` artifact. The current overview uses deterministic synthetic fixtures and is evaluation only.

## Boundaries

- The browser never connects to PostgreSQL, holds OAuth/provider tokens, chooses tenant/role/policy/provider authority, runs scans or calculates posture.
- RED, YELLOW, GREEN and GRAY are copied from server DTOs and mapped only to accessible text, symbol and color presentation.
- Native signed scans, imported partial evidence and no evidence remain distinct.
- No target-controlled HTML, remote modules/assets, service worker, evidence cache, persistent portfolio storage or browser authorization header is allowed.
- Production Node.js is not introduced. Node 24 and npm 11 are build/test tools only.

## Workspace

- `apps/dashboard`: responsive dashboard shell and Storybook configuration.
- `packages/api-client`: checked-in OpenAPI-generated types and same-origin cookie client.
- `packages/design-tokens`: versioned light, dark and high-contrast semantic tokens.
- `packages/ui`: React Aria-based accessible primitives.
- `packages/frontend-policy`: presentation mappings only, never compliance decisions.
- `packages/test-fixtures`: deterministic synthetic server responses.
- `tooling`: dependency and browser-authority drift checks.

The application is type-checked by TypeScript 6.0.3. The isolated OpenAPI generator currently uses TypeScript 5.9.3 because `openapi-typescript` 7.13.0 has not declared TypeScript 6 peer compatibility; generated output is checked into the repository and drift-checked. No peer-dependency override is used.
