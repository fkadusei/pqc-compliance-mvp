# ADR 0178: Private provider-test browser flow and atomic completion

## Status

Built components with local PostgreSQL and Chrome evidence. ADR 0179 subsequently qualifies the joined local OIDC/browser/PostgreSQL path and disposable manual launcher. Customer IdPs and production custody/listeners remain B4.

## Decision

The separate provider UI sends a strict test command with the selected candidate's current version to the private start endpoint. Tenant and administrator authority come from the session. The evaluation coordinator rechecks governance, resolves the exact approved candidate authenticator, creates state/nonce/PKCE through existing registered profiles, persists admission and issues the B3D2 confirmation. It retains at most 64 pending entries in evaluation memory and sends the validated provider authorization URL to the browser. The resolver must pin the candidate's public trust, client, credential custody and callback URL; arbitrary network discovery is not supplied.

Administrator cookies remain SameSite=Strict. The IdP redirects to a static callback landing page; that page does not authorize or exchange a code. Its fixed same-origin script immediately removes the query from browser history and POSTs only code/state with current session cookies and matching CSRF. The callback script has no external dependency, persistence, inline script or interpolation. The handler accepts exact loopback HTTPS host/origin, strict media/fields, bounded bodies and concurrency, and fixed errors. Public muxes register no routes. Gateways must redact callback queries and bodies; history removal cannot undo an upstream access log.

The coordinator verifies the original session, commits one durable claim, then completes the exact authenticator once. A claim/exchange error is terminal and requires a new test. After successful verification, uncertain database completion can retry the same saved proof and confirmation without another code exchange. A restart loses evaluation intent/proof custody and therefore requires a new test; database claims never reopen. Successful testing grants no role/session and leaves the candidate inactive.

Migration 070 adds a completion timestamp and SHA3-384-labelled digest of the original verified proof. `CompleteProviderTestAttempt` is a trusted coordinator API, never an HTTP endpoint accepting proof claims. It revalidates current B3D2 governance, exact session/command/state/candidate/claim and proof identity. The proof's original authentication time and expiry are preserved; its persistence test timestamp uses the current authorized transaction time. This permits retry before expiry without extending authentication freshness. Completion, candidate/test/receipt/audit and confirmation consumption commit in the same transaction. A deferred constraint rejects completion without the matching test and consumed confirmation receipt. Changed-proof replay fails.

No new algorithm or tenant selection is introduced: OAuth correlation, PKCE and immutable proof identity use existing registered profiles. The in-memory coordinator has only an explicitly named evaluation constructor; its HTTP handler additionally refuses non-loopback deployment.

## Verification and remaining work

Component tests cover one exchange with save-only retry, failed exchange replay, wrong session and expiry. PostgreSQL tests cover bad-proof rollback, completion and exact/changed replay. Local Chrome exercises callback navigation from a different site, Strict cookies, same-origin completion, script CSP, no rendered callback material and URL clearing using a controlled workflow fixture. Existing real OIDC verification has separate local TLS evidence. These do not establish a combined production or real-IdP browser path.

Next: compose the real OIDC adapter, approved evaluation resolver, PostgreSQL backend, private static UI and callback handler in one disposable qualification/manual environment; exercise complete start/sign-in/callback/save/reload and outage recovery. Then add Enable/Rollback controls. Production requires approved custody, private deployment, query-log redaction, supported-browser/HA/retention qualification and independent approval.
