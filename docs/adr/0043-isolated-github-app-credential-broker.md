# ADR 0043: Isolated GitHub App credential broker with replaceable signing custody

- Status: Accepted
- Date: 2026-08-14

## Context

The GitHub acquisition adapter needs repository-scoped installation tokens, but a scan worker processes untrusted source and must not hold a long-lived GitHub App private key. GitHub requires an RS256-signed App JWT to create an installation token. If the token request omits repository or permission restrictions, it can inherit all repositories and permissions granted to the installation.

## Decision

Create a separate `pqcscan-credential-broker` process and shared `internal/providerauth` data contract.

1. The broker listens only on a pre-existing private directory's `0600` Unix socket. It has no TCP listener.
2. Requests contain only a closed provider, governed integration/repository IDs, and `repository_contents:read`. Strict bounded JSON, fixed routing, bounded concurrency, and no-store responses fail closed.
3. Operator configuration maps those IDs to one GitHub installation ID and one numeric repository ID. The broker always sends exactly one `repository_ids` entry and `permissions:{"contents":"read"}` to GitHub.
4. The broker verifies the response contains only contents-read plus optional implicit metadata-read authority and exactly the requested repository ID. Broader, missing, substituted, malformed, expired, redirected, or oversized responses are rejected.
5. Installation tokens are opaque, cached only in broker memory per repository, and refreshed before expiry. App JWTs and installation tokens never appear in audit output, errors, configuration, worker storage, PostgreSQL, or result outboxes.
6. GitHub App JWT construction is behind `AppDigestSigner`. GitHub-mandated RS256 claims use a 60-second clock-skew allowance and nine-minute lifetime, below GitHub's ten-minute maximum.
7. `development_rsa_file` is an explicit evaluation-only adapter: it reads one bounded `0600` RSA private key into the broker process. It is not part of the scanner worker and it never reads target repositories. Production images must replace it with non-exportable KMS/HSM/Vault/platform-keystore signing and omit the file adapter.
8. Successful credential delivery requires an audit record. The evaluation sink emits structured restricted operational JSON; production requires an authenticated immutable audit sink.

The RSA algorithm here is a provider-imposed authentication mechanism. It does not sign PQCScan results, evaluate customer cryptography, or weaken the required `ML-DSA-65+Ed25519-v1` result-signature profile.

## Consequences

- Compromise of a scan worker does not directly disclose the GitHub App private key.
- A stolen installation token is limited to one mapped repository, read-only contents, and roughly one hour.
- Broker and worker currently rely on same-host Unix filesystem permissions, typically the same dedicated UID. Production workload authentication, peer verification, process isolation, egress policy, non-exportable signing, key rotation, immutable audit, and signed packaging remain required.
- GitLab, Bitbucket, Azure DevOps, and mirror adapters can implement the same shared contract without importing GitHub JWT behavior.

## Subsequent refinement

ADR 0044 upgrades the repository credential request to contract 2.0.0. The private socket is now transport only: the broker must independently redeem exact organization/runner/job/lease/attempt/repository/commit authority plus a memory-only acquisition capability through the control plane. Token caches are isolated by complete lease authority rather than repository alone. ADR 0044 supersedes items 2 and 5 above where they describe the earlier request and cache keys; this ADR continues to govern GitHub App key isolation, exact provider permission narrowing, and replaceable signing custody.

ADRs 0091 and 0092 add immediate collector and worker token revocation after the final provider read. ADRs 0093 and 0094 move cleanup into isolated brokers and add secret-free pre-issuance/issued/confirmed state, fingerprint authorization before provider egress, and repository quarantine across lease/run attempts. The broker can retain an already-invalid token only in memory. Active revocation after simultaneous process loss cannot be achieved from a token fingerprint. ADR 0095 keeps this secret-free path as the built/default profile and reserves encrypted broker recovery behind separate implementation and qualification gates.

## Rejected alternatives

- Store the App private key or a global provider token in each worker.
- Allow jobs to select installation IDs, provider repository IDs, URLs, or permissions.
- Request an installation-wide token and rely on the worker to avoid other repositories.
- Log raw GitHub responses or credentials for troubleshooting.
- Treat GitHub's RSA App authentication as the PQCScan result-signing design.
