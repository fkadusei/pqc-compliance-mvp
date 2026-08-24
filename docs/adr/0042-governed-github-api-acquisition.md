# ADR 0042: Governed GitHub API acquisition with brokered short-lived credentials

- Status: Accepted
- Date: 2026-08-14

## Context

The worker already accepts only a governed integration ID, repository ID, and immutable Git object ID. The local-Git adapter is useful for evaluation, mirrors, and disconnected environments, but managed and customer-cloud deployments also need a provider-native path. A job-supplied clone URL or token would let an untrusted request choose transport authority, broaden network access, and risk credential disclosure. Giving the worker a GitHub App private key would also combine repository acquisition with long-lived credential custody.

## Decision

Add a provider-neutral `RepositoryCredentialSource` contract and a `github_api` repository adapter with these boundaries:

1. Operator configuration maps `(integration_id, repository_id)` to a reviewed GitHub owner/repository. Jobs cannot contain a URL, owner, provider account, token, permission, or local path.
2. The worker requests only the closed `repository_contents:read` permission from a credential broker over a private Unix socket. Tokens are opaque, memory-only, bounded, UTC-expiring credentials. They are refreshed shortly before expiry and are never written, logged, returned, or placed in PostgreSQL or the outbox.
3. The worker does not ingest or store a GitHub App private key. The separately deployed broker in ADR 0043 owns App authentication, installation authorization, repository membership checks, token issuance, rotation, and audit.
4. The adapter resolves the exact commit through the Git database API, traverses trees non-recursively under operator quotas, rejects truncated trees, redirects, links, submodules, special entries, traversal, duplicates, and identity substitution, and downloads only authorized blobs.
5. Every blob is streamed into a private `0600` file and verified against its Git object identity (`SHA-1` for current Git objects or `SHA-256` for repositories using that object format). Git SHA-1 verification is protocol compatibility, not a PQC readiness or policy decision.
6. HTTPS is mandatory except for an explicit loopback test/development mode. A provider base URL supports both GitHub.com and a governed GitHub Enterprise Server API prefix. The API version is selected from a closed compatibility-tested set: `2026-03-10` for GitHub.com and `2022-11-28` for currently supported GitHub Enterprise Server releases.
7. The existing provider-independent workspace inspection remains mandatory after materialization.

## Consequences

- The acquisition adapter is loosely coupled from credential issuance and from GitHub App key custody.
- Hosted, BYOC, and on-premises deployments can supply different broker implementations without changing job, scanner, finding, or report contracts.
- The evaluation token-broker service is now implemented under ADR 0043. Production workload identity/mTLS, non-exportable App/result signing, immutable audit, restricted egress, signed images, and deployment policy remain required before remote scanning is production-ready.
- GitHub is the first provider implementation. GitLab, Bitbucket, Azure DevOps, and mirror-based adapters must reuse the same governed-target and short-lived-credential principles but need separate reviewed contracts and adversarial tests.

## Subsequent refinement

ADR 0092 bounds one acquisition to four distinct memory-only tokens and revokes all of them after commit, tree, and blob I/O, before workspace inspection and scanning. Cleanup failure overrides provider-data errors and fails acquisition. The exact private fixture now passes through live acquisition, deterministic scanning, hybrid signing, and PostgreSQL acceptance; released mTLS and managed result-signing deployment plus crash recovery remain open.

## Rejected alternatives

- **Job-supplied clone URLs or tokens:** untrusted work would choose authority and network destinations.
- **A GitHub App private key inside every worker:** expands long-lived secret exposure and couples key custody to untrusted-content processing.
- **A global personal access token:** excessive scope, weak tenant separation, and difficult rotation/audit.
- **Running provider CLIs or repository hooks:** increases ambient configuration and code-execution surface.
- **Trusting response size without object verification:** cannot detect same-length blob substitution.
