# ADR 0165: Secret-free provider-management domain contract

## Status

Accepted and implemented for source 0.94.0 as `PQC-043C2B3A`. Durable PostgreSQL state, HTTP adapters, provider testing ceremonies, session revocation, route switching, rollback and live-provider qualification are not implemented by this decision.

## Context

ADR 0164 separates managed-local installation from later optional OIDC and SAML 2.0 providers. The next implementation needs one authority model and one schema for both the private administrator UI and separately authenticated automation. Building persistence or HTTP handlers before that common domain contract would let transports invent different fields, authority rules, secret handling or enablement semantics.

The existing `federatedproof` schema proves two subjects for evaluation conformance and recovery readiness. It is not appropriate as the default durable provider-enablement record because ordinary enablement needs one current administrator, one successful exact test subject and only the additional evidence selected by organization policy.

## Decision

Add `internal/providermanagement` schema 1.0.0. It defines the bounded `DRAFT`, `STAGED`, `TESTED`, `ACTIVE`, `DISABLED` and `REVOKED` lifecycle; exact user or administration access-plane binding; OIDC or SAML-brokered provider selection; algorithm-labelled configuration digests; one-subject minimized test proof; and optional canonical policy evidence for fresh assurance, second subject, dual approval or a change window.

The common service accepts an `Authority` object constructed from authenticated server governance, never from a browser or generic API body. It requires one current organization-administrator role and current credential, lifecycle and revocation versions. UI and automation adapters must authenticate independently before constructing that authority. The store contract must repeat those checks inside the tenant transaction.

Configuration contains only allowlisted public metadata, stable group mapping, public-trust references and optional opaque credential-custody references. Unknown JSON fields fail closed. Passwords, client-secret bodies, private keys, tokens, assertions, arbitrary settings and local paths have no contract field. Test adapters return a minimized immutable subject/group/assurance proof only; raw authentication artifacts cannot cross the seam.

The service validates tenant, provider, access plane, configuration digest, expected version, proof issuer/group/assurance/freshness and store output. It rejects active or revoked candidate testing, cross-tenant results, provider/configuration substitution, noncanonical policy evidence and stale transitions. The contract exposes list, detail, create, test and enable seams. Disable and explicit rollback remain deliberately absent until their transactional semantics are implemented with persistence.

## Consequences

The private React/Go-BFF path and future automation adapter now have one executable domain vocabulary and cannot define transport-specific provider authority. The contract is cloud-free and provider-neutral, so on-premises and air-gapped deployments can use the same lifecycle.

This is a built, repository-tested contract only. `PQC-043C2B3B` must add forced-RLS PostgreSQL candidate, test and policy-evidence persistence with exact replay, stale/conflicting mutation and tenant-isolation tests. Atomic cutover/session revocation, explicit rollback, private HTTP/UI adapters and production sessions remain later sub-slices.
