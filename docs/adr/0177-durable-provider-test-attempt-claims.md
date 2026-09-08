# ADR 0177: Durable provider-test attempt claims

## Status

Implemented PostgreSQL admission and exclusive claim within B3D3. Browser callback transport, raw-intent custody and verified completion handoff remain unfinished.

## Decision

Migration 069 stores a five-minute provider-test attempt bound to the authenticated administrator session digest, parsed test command digest, exact candidate version/configuration digest/access plane and OAuth-state digest. No login code, PKCE verifier, cookie, token, assertion or private material persists in this table. Existing algorithm-labelled SHA3-384 correlation and command-digest profiles are reused.

`ProviderBrowserStore.BeginProviderTestAttempt` independently rechecks the same session/group/custody/policy governance as B3D2 and reloads the current candidate. Exact pending retries retain the original expiry; changed state/session/command or claimed/expired attempts fail. Per organization, 64 live pending attempts and 4096 retained attempts cap storage and admission. The organization lock serializes quota checks.

`ClaimProviderTestAttempt` repeats current governance and candidate checks, then atomically sets one immutable claim timestamp before any identity-provider exchange. Two callbacks yield at most one claim. A crash or lost response after that commit cannot reopen the attempt or authorize another code exchange. Recovery requires a new explicitly authorized test; a claimed record alone never indicates success. An expired record remains expired even after process reconstruction.

The table has forced RLS, organization-bearing keys, unique request/state identities and application grants limited to select/insert/claim-timestamp update. A trigger prohibits claimed inserts, rewriting bound fields, repeated claims and reopening. Application deletion is denied. Start/claim changes and their safe audit events commit together.

## Boundaries and next work

The two-session claim test exposed an existing cutover defect: assigning one last-request ID to every revoked session violated the tenant-unique session request constraint. Cutover now derives each internal request ID from the operation ID plus the existing session digest. The operation digest and atomic transition receipt remain unchanged; no new cryptographic algorithm or wire format is introduced. Both simultaneous administrator sessions are revoked in the regression test.

These methods are trusted internal operations, not public routes or provider-test success. The private coordinator must generate and retain the full authentication intent in approved custody, supply the matching digest, accept only the current browser/session callback, claim before exchange, call ADR 0176 verification, and durably hand verified facts to B3D2. Confirmation, consumption and result receipt semantics must remain explicit when completing that connection. Bounded retention/cleanup, provider exchange uncertainty, restart/outage and supported-browser qualification remain required. No automatic replay or fallback is permitted.
