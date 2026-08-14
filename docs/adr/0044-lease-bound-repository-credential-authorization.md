# ADR 0044: Lease-bound repository credential authorization

## Status

Accepted for the current unreleased development slice.

## Context

ADR 0043 isolated GitHub App private-key custody and narrowed installation tokens to one repository with contents-read. Its private Unix socket still treated local socket access as authority. A compromised worker could therefore request another repository configured in the broker without proving that the repository belonged to its active job and lease attempt.

Production and local evaluation need the same deterministic authorization semantics without requiring a cloud KMS, service mesh, or public GitHub account. Plaintext lease capabilities must not enter PostgreSQL, audit, logs, reports, outboxes, or provider configuration.

## Decision

PostgreSQL creates a cryptographically random 256-bit acquisition capability in the same serializable transaction that creates a lease. The lease response carries the capability once to the authenticated runner. PostgreSQL stores only its SHA3-384 digest.

Repository credential contract 2.0.0 binds provider, integration, repository, contents-read permission, immutable commit, organization, runner, job, lease, and attempt to the opaque capability. The worker propagates this exact authority through the acquisition seam. Before issuing or returning a provider token, the credential broker authenticates separately to the control plane and redeems the request against current tenant-scoped PostgreSQL state.

Authorization requires the exact capability digest, active lease, running job, authenticated organization and broker, expected runner/attempt, exact governed integration/repository/commit, unexpired lease, no cancellation request, and fewer than 32 authorizations for the lease. Authorization and denial are audited with governed identifiers but never the capability. Provider-token cache entries are additionally keyed to the complete lease authority so they cannot cross attempts.

The local profile uses separate private rotating bearer files and loopback HTTP. Production replaces those authentication adapters with workload identity or mTLS without changing the authorization/store contracts. Mock provider, Unix socket, control-plane client, and worker tests run without production services. The Docker PostgreSQL integration suite verifies real RLS, digest-only persistence, cancellation denial, and audit constraints.

## Consequences

- Socket possession alone no longer authorizes a repository credential.
- Cancelling a job immediately prevents new broker authorization, even before the worker's next heartbeat closes the lease.
- A database disclosure does not reveal acquisition capabilities.
- A valid capability is a short-lived bearer secret and must remain memory-only.
- The control plane becomes an online authorization dependency for broker cache misses and credential requests.
- A provider token already delivered before cancellation may remain valid until provider revocation or expiry. The worker heartbeat stops normal use; production revocation telemetry and incident controls remain required.
- Static bearer authentication, file-based App signing, stdout audit, and loopback transport remain evaluation adapters, not production controls.

## Rejected alternatives

- **Trust the Unix socket:** does not bind the caller to an active lease.
- **Persist the plaintext capability:** turns database and backup access into repository authority.
- **Let the worker assert organization/job/lease fields without redemption:** adds labels, not authorization.
- **Add a new control-plane signing key immediately:** creates another private-key custody problem before KMS/HSM/Vault selection. Hybrid-signed offline acquisition grants remain an air-gapped deployment option after key custody is available.
