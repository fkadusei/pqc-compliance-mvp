# ADR 0171: Private provider-management read API

## Status

Accepted and implemented for source 0.100.0 as `PQC-043C2B3D1`. It is a no-listener private read handler and concrete session-authority adapter, not a mutation API, UI or production deployment.

## Decision

Add two private GET routes for bounded candidate list and exact detail. `ProviderManagementHandler` requires an exact HTTPS private origin, private-only composition, host-only session cookie, same-origin Fetch Metadata, no body, strict plane query and bounded concurrency. It resolves authority server-side and calls the shared `providermanagement.Service`; public muxes do not register it.

`postgres.Store.AuthorizeProviderRead` digests the opaque cookie before lookup, reloads current session state and derives managed-local account or exact federated authority. Cookie/token bodies never enter domain authority, response, receipts or audit. Responses are no-store JSON and errors are fixed classifications.

Mutation routes remain absent until B3D2 adds purpose-bound one-use browser intents plus CSRF. The checked-in private OpenAPI contract includes reads only. B3D3 will add the UI; B3D4 adds separately authenticated automation.
