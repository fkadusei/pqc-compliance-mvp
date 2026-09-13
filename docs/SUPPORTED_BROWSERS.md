# Browser support and qualification

## Current evidence

PQCScan’s private provider-administration interface is **locally qualified at the browser-engine level** with the exact Playwright 1.60 container pinned by digest in CI and the local container script.

| Engine | Current evidence | What it represents | What it does not prove |
|---|---|---|---|
| Chromium | Automated private-admin workflow, accessibility, responsive layout, inert content and screenshots | Representative Chromium behavior used by Chrome and Edge | Native Chrome/Edge builds, enterprise extensions or organization policies |
| Firefox | Cross-engine policy/provider/LDAP, inert-field and responsive workflow | Representative Firefox engine behavior | Every native Firefox channel, accessibility integration or enterprise policy |
| WebKit | The same cross-engine workflow with a bounded 90-second test limit | Representative WebKit behavior used by Safari | Native Safari/macOS/iOS accessibility integration or managed-device policies |

The engine tests use one worker, no retries, reduced motion, no external network, no service workers, no downloads and ephemeral `noexec,nosuid,nodev` output. The cross-engine container runs as root with `HOME=/root`; Firefox rejects a root process whose HOME is owned by another account, so CI sets this only on that step. Chromium and Firefox have a 45-second limit; WebKit has 90 seconds because repeated container evidence showed higher resource-sensitive action latency. A failure in any engine fails the browser CI job. The comprehensive Chromium suite separately retains repeated axe accessibility analysis and deterministic screenshots; third-party axe execution is not repeated in the cross-engine timing gate. Color alone never communicates status or cryptographic posture.

## Production support rule

A production release may call a branded browser supported only after the exact native version and deployment profile pass the applicable private/public login, cookie, CSRF, CSP, redirect, session revocation, provider callback, accessibility, zoom/reflow and enterprise-policy runbook. Engine evidence is necessary regression coverage but is not that final claim.

Organizations may initially approve a narrower set, such as managed Chrome and Edge, without changing application authority. Unsupported or unqualified browsers must receive a clear product message; they must never trigger authentication fallback or weaken security headers.

## Developer and operator verification

Run `make test-frontend-browser-local` to execute the pinned network-isolated dashboard, private Chromium and three-engine private-admin suites. CI runs the equivalent commands from `.github/workflows/ci.yml`. Browser artifacts are temporary and must not contain provider tokens, passwords, callback payloads, private keys or customer evidence.
