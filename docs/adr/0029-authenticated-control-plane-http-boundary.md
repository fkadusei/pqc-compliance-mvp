# ADR 0029: Authenticated control-plane HTTP boundary

- Status: Accepted
- Date: 2026-08-10

## Context

The v0.23 PostgreSQL store is deliberately unaware of HTTP and identity providers. Its organization argument controls transaction-local row-level security, so accepting that value from a browser or runner body would turn a defense-in-depth mechanism into a tenant-confusion vulnerability. Browser administrators and scanner runners also require different permissions and authentication mechanisms.

## Decision

Add a standard-library Go HTTP service as a thin adapter over `internal/storage/postgres`. Authentication returns a typed principal containing an organization, subject, and roles. Middleware requires an organization-administrator user for governance/job/key operations and a runner principal for lease/result operations. Handlers derive organization, actor, and runner identity from that principal.

Job requests name an asset ID but do not carry an owner snapshot. The API reloads governed asset metadata and authors the job ID, request timestamp, and requesting actor. Result upload first matches the signed envelope tenant and runner to the authenticated principal, then delegates signature, lease, replay, chronology, compatibility, and atomic persistence to the existing deterministic contracts.

Keep authentication behind an interface. Provide a permission-checked, high-entropy static bearer adapter only for local evaluation and deterministic tests. Production user authentication will use OIDC; production runner authentication will use workload identity or mTLS. Neither replaces the signed result submission.

Use strict bounded JSON, explicit response DTOs, generic error messages, request IDs, no-store responses, loopback binding by default, and server timeouts. Do not add a framework dependency for this small route set.

## Consequences

Tenant and actor fields cannot be selected by an HTTP body, and admin credentials cannot call runner routes or vice versa. API field casing and contents are independent of database structs. The same service works behind SaaS, dedicated, BYOC, on-premises, and air-gapped ingress adapters.

The static adapter is not a production identity solution. Rate limiting, OIDC/JWKS, mTLS/workload identity, credential lifecycle, API discovery/OpenAPI, structured observability, and deployment TLS remain required. PostgreSQL RLS remains essential defense in depth but cannot protect against a fully compromised API process that possesses the runtime database credential.
