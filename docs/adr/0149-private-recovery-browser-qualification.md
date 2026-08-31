# ADR 0149: Private recovery browser qualification

## Status

Accepted for `PQC-043C2A2C2B2C3B2A` with source 0.80.0. Browser transport behavior is locally qualified against disposable TLS; full composed restart/file/dependency recovery remains planned.

## Decision

Use the existing Playwright-core and installed Chrome to submit the exact private begin/completion forms over disposable HTTPS. The test asserts browser-generated Origin/cookies/form media, empty success, replay denial and a distinct public TLS server returning 404. Secret values enter only the child environment and are never printed. This complements, but does not replace, the real PostgreSQL adapter qualification.

## Consequences

Supported-browser breadth and the exact composed restart/file/outage drill remain `C3B2B`.
