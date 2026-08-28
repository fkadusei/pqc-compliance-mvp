# ADR 0110: Pinned browser, accessibility and visual harness

## Status

Accepted for `PQC-049A`. The exact test-only dependencies, deterministic fixture/same-origin browser paths, local container runner and separate CI browser job are implemented in source version 0.49.0. This is a built cloud-free browser harness, not WCAG conformance, approved production identity, a live customer-browser qualification or a deployable web artifact.

## Context

ADRs 0104–0109 build the frontend architecture, session/BFF contracts, bounded read path, strict browser DTO validation, typed cryptographic detail and deterministic visual system. `PQC-045C` retained reviewed Storybook images, but command-line Chrome could not provide an exact phone layout viewport and those images were not active pixel comparisons. Unit/jsdom and Go HTTP tests also cannot prove real browser keyboard behavior, browser storage absence, same-origin request headers, DOM injection closure or automated page accessibility.

The first browser slice must remain cloud-free and synthetic. Interactive live OIDC/BFF/PostgreSQL composition is separately tracked as `PQC-047A2`; production identity, custody, gateway and supported-browser qualification remain later work. Test tooling must not become a product runtime dependency or introduce remote browser services, customer evidence, persistent traces, unpinned browsers or arbitrary outbound requests.

## Decision

### Exact test dependency and browser selection

Add exact development-only dependencies:

- `@playwright/test` `1.60.0`;
- `@axe-core/playwright` `4.12.1`; and
- `playwright-core` `1.60.0` as an explicit direct pin.

Deque's package declares a broad `playwright-core >=1` peer. Without the direct pin npm resolved a second 1.62.1 core beside the 1.60.0 test runner, causing incompatible `Page` types and silent browser-contract drift. The root direct pin makes the runner, browser revision and accessibility adapter use one reviewed 1.60.0 core. Every package remains exact in the existing lockfile and npm lifecycle scripts remain disabled.

Playwright, axe and browser binaries are development/CI inputs only. They are excluded from the production dependency audit and future Go/static web artifact. They add no PQCScan cryptographic use or key-custody boundary.

### Reproducible Linux browser environment

The canonical visual environment is Microsoft Playwright `v1.60.0-noble` pinned by immutable multi-architecture manifest digest `sha256:9bd26ad900bb5e0f4dee75839e957a89ae89c2b7ab1e76050e559790e946b948`. It contains the browser revision matched to Playwright 1.60.0. A separate GitHub Actions `browser` job uses this image and exact Node 24.19.0; it does not change the existing Go/Helm/release job.

The local Docker runner uses the same digest, installs exact lockfile dependencies into named development-only volumes, then executes the browser phase with `--network none`, no host environment forwarding, a read-only repository mount and a bounded no-execute temporary results filesystem. Baseline updates are deliberate repository changes performed separately; an ordinary local run cannot rewrite source or snapshots.

An explicit `install-frontend-browser` target remains available for developers who prefer a local Playwright Chromium. Host-platform screenshots are diagnostic only; the retained canonical comparison is the pinned Linux environment because Playwright documents that rendering differs across operating systems and browser settings.

### Two browser data paths

Playwright starts two loopback-only strict-port Vite servers:

1. port 5174 uses the visibly labelled deterministic fixture repository and must make no `/auth` or `/v1` request; and
2. port 5175 uses the production-default `same-origin` repository while Playwright intercepts only the exact session, summary, asset-page and asset-detail routes and supplies strict synthetic authenticated DTOs.

The intercepted same-origin path is an authenticated browser fixture, not a BFF or identity-provider qualification. It proves the generated cookie client, runtime validators and React states under real Chromium. It cannot grant tenant/role authority or qualify cookies, PostgreSQL, OIDC, SAML, delegated service identity or gateway behavior. Those remain in existing Go/PostgreSQL tests and future matched composition.

The route fixture denies every non-loopback origin. Tests assert API methods, origins, query fields and absence of browser `Authorization`, organization, user and role headers. They also assert zero local/session storage, IndexedDB databases and service-worker registrations. No network body, trace or HTML report is uploaded by CI.

### Bounded browser evidence

The first harness covers:

- fixture-versus-same-origin labelling and request boundaries;
- skip-link and keyboard focus behavior;
- automated axe checks on dark, light, high-contrast and algorithm-detail pages;
- exact 390 × 844 reflow and contained horizontal table scrolling;
- deterministic portfolio/theme/detail screenshots with zero changed pixels in the canonical environment;
- session denial before portfolio reads;
- empty, unavailable and strict invalid-response closure;
- inert rendering of target-shaped HTML; and
- preservation of typed algorithm parameters and non-color status text/symbols.

Tests run one worker, no retries, fixed locale/timezone/color/reduced-motion context and no service worker. Screenshot diffs and traces remain local/ephemeral on failure. The suite uses only synthetic records and cannot be pointed at a live tenant by environment variable.

Automated axe detects only a subset of accessibility failures. Passing it is not WCAG 2.2 AA conformance, screen-reader qualification or inclusive user testing. Firefox, WebKit/Safari, branded enterprise browsers, zoom/reflow, large-portfolio performance, multi-tab session rotation, real cookie/CSP behavior and production identity remain explicit later gates.

## Alternatives considered

### Use whichever Chrome is installed

Rejected for canonical evidence. Host Chrome and command-line viewport behavior drift independently of the locked frontend and previously produced an invalid cropped 390-pixel reference.

### Add browser tests to the existing CI job

Rejected. Installing browser system dependencies into the Go/Helm/release job would widen and slow that environment. A separate digest-pinned job keeps failures and supply-chain scope explicit.

### Run against the evaluation OIDC/BFF/PostgreSQL lifecycle now

Rejected for this slice. No matched browser-serving executable exists yet, and inventing an authentication bypass would weaken rather than qualify the architecture. `PQC-047A2` will compose the existing production contracts without a bypass.

### Treat axe or screenshots as complete accessibility evidence

Rejected. Both are automated regression aids, not conformance or usability certification.

### Use a hosted browser or visual-diff SaaS

Rejected. It would add external custody, data-transfer, tenant-evidence and air-gap dependencies without demonstrated need.

## Consequences

- Browser behavior, accessibility checks, request boundaries and visual comparisons become repeatable in CI and locally through a cloud-free pinned container.
- A direct Playwright Core pin is intentional dependency debt and must move atomically with the runner, container and snapshots.
- CI duration and repository binary snapshot size increase, but the browser job is isolated and contains synthetic data only.
- Production OIDC/SAML, cookie/CSP/gateway qualification, manual WCAG assessment, supported-browser matrix, live tenant data and matched packaging remain unqualified.
- No report/API schema, database migration, posture rule, provenance rule, product cryptographic profile, tenant authority or production runtime changes.
