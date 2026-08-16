# ADR 0063: Approved GitHub repository collector core

- **Status:** Accepted
- **Date:** 2026-08-15

## Context

Webhook-driven discovery cannot provide scheduled evidence when a provider event is delayed, disabled, or unavailable. PQCScan needs a read-only collector path, but a collector must not invent tenant, asset, repository, network, credential, policy, or scan authority. The existing GitHub credential broker is bound to an active scan-job lease and cannot be broadened silently for discovery polling.

## Decision

Add a provider-neutral repository collector core. One bounded `CollectorAuthority` binds organization, collector, integration, scope, run, asset, repository, full ref, authorization time, and an expiry no more than one hour later. The collector validates authority before and after external I/O. Provider output may supply only the immutable commit identity and must match the authorized repository/ref exactly.

The initial GitHub adapter uses only fixed operator mappings and a fixed HTTPS base, with plaintext allowed solely for explicit loopback testing. It refuses redirects, bounds responses to 64 KiB, requires the reviewed API version, rejects duplicate JSON keys, verifies the exact returned ref and commit object, and obtains an opaque short-lived token through an injected credential contract. Raw provider bodies, tokens, URLs, errors, source code, and private keys are not included in normalized observations or coverage.

Successful collection emits distinct `repository-collector` provenance into the existing immutable observation/intention transaction. Coverage is closed as COMPLETE or FAILED with expected/observed target counts and fixed failure codes. Failure or missing coverage cannot produce GREEN; scheduled lifecycle aging remains the visibility authority. Migration 019 additively permits `repository-collector` in observation and lifecycle provenance while retaining the 1.0.0 normalized shape and existing webhook compatibility.

This decision does not implement a deployable collector process or concrete production credential source. The next slice must add a dedicated authenticated collector workload, durable administrator-approved run authority, brokered exact-scope credentials, durable coverage/audit records, and production denial/rotation/egress qualification. The scan worker lease-bound broker remains unchanged.

## Consequences

- The first collector logic is cloud-free testable without weakening scan-job credential authority.
- Provider response substitution, redirects, ambiguous JSON, expiry, and raw-error leakage fail closed.
- Webhook and collector observations retain distinct provenance while sharing deterministic reconciliation and dispatch.
- Production collector identity, credential custody, scheduling, durable coverage, operations, and live provider evidence remain explicitly unqualified.

## Rejected alternatives

- Reusing an active scan lease or acquisition grant for discovery polling.
- Letting GitHub JSON select organization, asset, integration, repository, ref, or scope.
- Persisting provider responses, access tokens, URLs, or raw errors for troubleshooting.
- Treating provider silence or a failed collection as unchanged or healthy evidence.
