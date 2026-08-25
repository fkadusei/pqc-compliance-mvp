# GitHub integration live qualification

## Status and scope

The runbook remains incomplete and neither GitHub.com nor GitHub Enterprise Server is production qualified. The exact GitHub.com evaluation path passes imported-KMS App JWT acceptance, one-repository read-only scope, migration-025 collector AUTHORIZED/ISSUED/CLEANUP_CONFIRMED state, broker-owned immediate revocation, normalized observation and dispatch, then exact worker commit/tree/blob verification, migration-024 lifecycle state, broker-owned revocation, 140-file deterministic scan, source deletion, hybrid evaluation signing, durable outbox and PostgreSQL acceptance. Released mTLS workloads, managed result keys, webhook ingress, restricted egress, complete audit correlation, rotation, recovery and independent approval remain.

It does not qualify result signing, user SSO, or an arbitrary GitHub organization. Follow the master [production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and use the [evidence template](../PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Prerequisites

- An isolated GitHub organization/enterprise and synthetic repositories containing no sensitive production code.
- A dedicated GitHub App installed only on approved test repositories with Contents read and metadata read only, plus webhook events explicitly required by the integration.
- An approved RS256 runtime custody adapter. The built AWS KMS path requires a separately approved GitHub-key import/escrow ceremony; `development_rsa_file` cannot receive production qualification.
- Exact integration, installation, numeric repository and immutable-ref mappings in authenticated governance state.
- Released collector and broker image digests, approved workload identities, restricted DNS/HTTPS egress and provider audit access.
- Temporary webhook secret versions held by an approved custody provider.

Never record App private-key material, JWTs, installation tokens, webhook secrets, bearer tokens, repository contents or raw GitHub response bodies.

## Qualification procedure

1. Record GitHub.com or GHES version/API base, API version, organization, App ID, installation ID, numeric repository IDs, permissions, event subscriptions and immutable image/configuration digests.
2. Verify the App is not installed organization-wide unless explicitly required and independently approved. Confirm no write, administration, Actions, packages, issues, pull-request or secret permission is granted.
3. Run cloud-free gates from the exact release commit:

   ```bash
   make test-local
   make test-discovery
   make test-workload-identity
   make test-signing-custody
   ```

4. Run `make test-aws-kms-app-live`, then `make test-github-app-live` with the exact approved identifiers. Retain only safe KMS/GitHub request IDs and fixed outcomes; the gate must revoke its token and prove bounded denial.
5. Run `make test-github-collector-live`. Confirm the collector receives server-selected authority; AUTHORIZED is durable before provider issuance; ISSUED retains only credential fingerprint/expiry; the broker independently redeems authority; exactly one mapped ref resolves; the collector returns credential ID plus token only to the broker; substituted cleanup is denied before provider egress; broker revocation returns 204; CLEANUP_CONFIRMED is durable with no token canary; normalized observation acceptance then succeeds; COMPLETE coverage is durable; repeated credentials are denied; and one immutable scan job binds the discovered commit.
6. Run `make test-github-worker-live`. Confirm AUTHORIZED is durable before issuance, ISSUED contains only an algorithm-labelled fingerprint/expiry, substituted cleanup is denied before provider egress, the broker performs token revocation, CLEANUP_CONFIRMED is durable, a different lease is quarantined until confirmation or expiry, the exact job and Git objects remain bounded, the workspace is deleted before signing, the hybrid result is accepted, the outbox clears, and completed authority cannot obtain another credential.
7. Send a signed synthetic webhook for the same governed mapping. Confirm duplicate delivery is idempotent, changed-content replay conflicts, and provider event content cannot create authority by itself.
8. Correlate PQCScan request/run/lease/audit IDs with GitHub App authentication, installation-token and repository access audit identifiers without copying token or content bodies.

## Mandatory denial tests

- uninstalled App, wrong installation, repository, integration, organization or immutable commit;
- branch/tag substitution, mutable ref where immutable authority is required, absent object and duplicate/ambiguous JSON;
- expired, cancelled, completed or wrong-collector run authority and changed capability;
- worker/controller role confusion at broker and control-plane boundaries;
- broader token permissions, broader repository selection and unexpected GitHub response authority;
- substituted credential ID/fingerprint/token/collector, missing issuance state, more than four unresolved exact lease or collector-run records, and a different lease/run while repository cleanup is uncertain;
- redirect to another host, non-HTTPS transport, DNS substitution and egress to a non-approved host;
- wrong/expired/revoked workload identity, unavailable App signer and invalid provider signature;
- invalid, stale or revoked webhook-secret version; bad HMAC; replay; oversized body; cross-tenant mapping; quota exhaustion.

Every case must deny before repository evidence or usable provider credentials are returned.

## Rotation, outage and recovery

- Rotate the App signer without broker restart if supported by the approved adapter; prove old authority denial after the overlap policy ends.
- Rotate webhook-secret versions through authenticated activation/revocation, including multi-replica overlap and emergency revocation.
- Remove and restore the App installation, repository permission and exact mapping separately.
- Exercise GitHub 401/403/404/409/422/429/5xx, abuse/rate limits, network timeout and recovery. Confirm bounded retry and deterministic dead-letter behavior.
- Restart worker, broker and collector replicas at each issuance/cleanup boundary. Demonstrate the ADR-0095 `secret_free_expiry_quarantine_v1` behavior: quarantine, confirmation/expiry release, no token persistence, lease/run-safe recovery and no duplicate accepted observation. Record that active provider revocation after every token-bearing process loses memory remains impossible. Qualify `encrypted_revocation_custody_v1` only if its future implementation and separate runbook are approved; never treat secret-free evidence as encrypted-custody evidence.
- For GHES, include supported-version upgrade, API compatibility and rollback evidence.

## Pass criteria

The exact provider/profile passes only when all authority, egress, token-scope, webhook, replay, rotation, revocation, rate-limit, outage and recovery cases pass; correlated audits and immutable identifiers are retained; secret canaries are clean; and independent reviewers approve. GitHub.com evidence does not automatically qualify GHES or another enterprise configuration.
