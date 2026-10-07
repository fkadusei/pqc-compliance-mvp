# PQCScan production qualification plan

Provider-policy qualification must exercise migrations 075-079 on an approved upgrade clone; exact existing-tenant initialization; current-policy versus proposed-policy authority; proposed assurance/freshness lockout prevention; safe two-administrator opt-in; self/wrong/stale/expired approval denial; equivalent proposal suppression; withdrawal versus activation races; six-state history; private/public listener exclusion; audit/receipt correlation; retention; and recovery with exact deployed identity/custody sources. Local PostgreSQL/Chrome evidence is not production qualification.

## Purpose and status

This is the master plan for testing PQCScan against approved production-representative infrastructure. It is executable guidance for future qualification; it is not evidence that any provider or platform has passed. Current capability status remains in [Status](STATUS.md), and completed evidence remains in [Validation](VALIDATION.md).

Production qualification is granted per exact deployment profile, provider, region, platform version, cryptographic profile, and release digest. A pass in one environment does not automatically qualify another.

## Non-negotiable qualification rules

- Use an isolated non-production qualification environment first.
- Use temporary workload identity. Never place long-lived credentials, private keys, secret values, tokens, JWTs, raw provider bodies, or private evidence in commands, CI logs, screenshots, tickets, or evidence packages.
- Use immutable resource identifiers, image digests, chart versions, policy digests, key versions, configuration schema versions, and source commits.
- Run positive, negative, substitution, revocation, expiry, concurrency, quota, outage, recovery, upgrade, and rollback tests.
- Correlate application events to provider/platform audit identifiers without recording secret material.
- Unknown, partial, skipped, blocked, stale, or incomparable evidence cannot pass.
- A cloud-free, mock, dry-run, rendered-manifest, or cross-build pass is prerequisite evidence—not production qualification.
- Every production-qualified claim requires independent security approval and an operations owner.

## Roles and separation of duties

| Role | Responsibilities |
|---|---|
| Qualification owner | Defines scope, schedule, assets, success criteria, and final evidence package |
| Platform operator | Provisions the exact test environment and executes approved operational changes |
| Security reviewer | Reviews identity, network, storage, cryptography, secret custody, and negative tests |
| Audit reviewer | Correlates PQCScan events with provider/platform audit records |
| Recovery lead | Executes outage, failover, backup/restore, rollback, and incident drills |
| Independent approver | Reviews evidence and grants or rejects the exact qualification claim |

The same person should not provision unrestricted authority, execute every test, and independently approve the result.

## Entry criteria

Do not begin live qualification until all applicable items are recorded:

- approved environment/account/project/cluster/region and data classification;
- exact source commit, release tag, OCI image digests, SBOM and provenance references;
- approved infrastructure plan and change window;
- temporary workload identities and least-privilege policies;
- immutable KMS/Vault/GitHub/database/platform resource identifiers;
- expected DNS, egress, ingress, storage, RuntimeClass/SCC and network-policy behavior;
- rollback and emergency revocation authority;
- audit-log access and retention;
- cost/quota limits and named incident contacts;
- cloud-free release gates passing from the same commit; and
- an evidence directory created from [the evidence template](PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md).

## Qualification domains

| Domain | Runbook | Current preparation |
|---|---|---|
| AWS KMS result signing | [AWS KMS qualification](AWS_KMS_QUALIFICATION.md) | Adapter, IaC and live gate built; live evidence pending |
| AWS KMS imported GitHub App signing | [AWS KMS App qualification](AWS_KMS_GITHUB_APP_QUALIFICATION.md) | Exact qualification import, fingerprint, CloudTrail and KMS-only live signing pass; rotation/reimport/denial/outage/operations remain |
| Google Cloud KMS result signing | [Google Cloud KMS qualification](GOOGLE_CLOUD_KMS_QUALIFICATION.md) | Adapter, Terraform and live gate built; live evidence pending |
| Vault webhook custody | [Vault live qualification](qualification/VAULT_WEBHOOK_LIVE_QUALIFICATION.md) | Resolver plus authenticated governance built/locally qualified; live evidence pending |
| GitHub App, repository and webhook | [GitHub live qualification](qualification/GITHUB_LIVE_QUALIFICATION.md) | Exact token, governed collector and full evaluation worker scan/acceptance pass; ADR 0095 selects secret-free as built/default and reserves encrypted recovery; released mTLS, webhook, rotation, egress and operations remain |
| Kubernetes and OpenShift | [Platform qualification](qualification/KUBERNETES_OPENSHIFT_QUALIFICATION.md) | Helm/release/local admission built; production platform evidence pending |
| PostgreSQL HA and recovery | [PostgreSQL qualification](qualification/POSTGRES_HA_QUALIFICATION.md) | Single-node stop/start locally qualified; HA evidence pending |
| OIDC and SAML | [Identity qualification](qualification/OIDC_SAML_QUALIFICATION.md) | Durable lifecycle/private workflow, runtime gate/status and managed-local grant/custody sources built/local; external group/token custody, policy/approval, identity/gateway/HA implementation and live evidence pending |
| LDAP and Active Directory | [LDAP/AD qualification](qualification/LDAP_ACTIVE_DIRECTORY.md) | Generic OpenLDAP plus Samba AD-shaped compatibility are locally qualified; private runtime status is built. AD channel binding, Windows/customer environments and production qualification remain absent |
| Workload PKI/SPIFFE | [Workload PKI qualification](qualification/WORKLOAD_PKI_QUALIFICATION.md) and [operations](WORKLOAD_IDENTITY_OPERATIONS.md) | Local CSI/renewal/revocation evidence retained; approved issuer pending |
| Release and admission | [Release resources](../deploy/release/README.md) and [Helm packaging](../deploy/helm/README.md) | Exact `v0.41.0` worker/broker pair independently verified, locally admitted and locally executed under ADR 0100 evaluation controls; production runtime/storage/custody/egress and independent approval pending |
| Air-gapped deployment | [Air-gapped qualification](qualification/AIR_GAPPED_QUALIFICATION.md) | Runbook prepared; mirror/offline trust evidence pending |

## Required execution sequence

### Phase 0: Reproduce the release baseline

Run from the exact commit and record uncached outcomes:

```bash
make test-governance
make test-local
make test-platform-builds
make test-signing-custody
make test-workload-identity
make test-certificate-lifecycle
make test-deployment-policy
make test-helm-package
make test-release-policy
```

Add `make postgres-migrate` and `make postgres-test` against a disposable database when persistence/API behavior is in scope. Record skipped opt-in tests separately.

### Phase 1: Establish identity and network denial

1. Prove administrator, workload, provider and database identities are distinct.
2. Prove wrong tenant, role, certificate, audience, issuer, repository, key, secret reference and service account are denied.
3. Prove default-deny ingress/egress and exact DNS/provider endpoints.
4. Prove plaintext, ambient proxy, redirects, wildcard authority and credential fallback are denied.
5. Correlate every expected denial with fixed application telemetry and provider audit identifiers.
6. For external identity providers, prove private runtime status matches the exact candidate version while unavailable/malformed status disables UI actions; then prove transition execution independently rechecks authority after the displayed status becomes stale.
7. Prove provider administration uses four distinct approved production-class grant, session-custody, policy and approval identities plus a separate production-class provider-test identity. Attempt evaluation, typed-nil and duplicate source substitution, revoke an approver after approval, and verify the operation closes within deployed deadlines without consuming confirmation authority.
8. For each enabled OIDC, SAML-brokered or LDAP provider-test source, retain the exact organization/provider/version/configuration digest, plane/profile, public trust reference, callback, client mode, opaque credential reference, source identity and bounded resolution times without retaining any secret or raw callback. Prove wrong source class/name, changed callback/trust/client/custody, cross-profile authenticator, expired authority, cancellation, restart-after-claim and one-exchange/save-only retry behavior. Repeat through the approved private listener and verify upstream access logs redact callback queries and bodies.
9. Prove managed-local grants follow exact current group membership/account/credential state and stop after external administration cutover. For each external provider, substitute tenant/provider/version/configuration digest/profile/subject/group/custody adapter, remove live group membership or token custody, and confirm denial without local or alternate-adapter fallback.
10. Verify every organization has exact administration/user baseline policy before enabling the private workflow. Prove policy digest recomputation, wrong-plane/tenant/actor denial, expired approval rejection, immutable history, audit atomicity, upgrade initialization and refusal to use a proposed weaker policy to authorize its own activation.
11. Mount the complete private provider mux behind the production operation boundary. Prove invalid origin/transport does not consume quota, the same tenant/administrator/operation limit is shared across replicas, different operations remain independent, clock/configuration changes close, `Retry-After` is bounded and the outer deadline cancels downstream provider/database work. Execute approved retention on a restore-tested clone; verify application-role denial, exact/changed replay, batch continuation, legal-hold pause, current policy/test/audit preservation and retained receipt correlation. Run exact native supported browser versions under representative enterprise policy in addition to pinned Chromium/Firefox/WebKit engine CI.

### Phase 2: Execute positive provider paths

Use the domain runbooks to exercise exact approved resources. Verify provider output locally whenever possible. Record resource version, operation IDs, latency, quota consumption and audit event IDs. Do not retain raw signatures, tokens, secrets or payloads unless the approved evidence policy explicitly permits safe public material.

### Phase 3: Rotation, revocation and downgrade

Exercise new-key/new-secret/new-certificate overlap, old-authority removal, emergency revocation, expired identity, disabled key/version, wrong algorithm/profile, rollback attempt, stale configuration and unknown version. Confirm no fallback and no old issuance after the cutoff.

### Phase 4: Failure and recovery

Exercise API, database, provider, signer, broker, node, pod, network, DNS and audit-sink loss as applicable. Verify liveness/readiness separation, bounded retries, no empty success, no duplicate work, no broadened authority, and deterministic recovery.

### Phase 5: Upgrade and rollback

Upgrade one replica/component at a time using immutable artifacts. Verify schema/profile compatibility, PDB/topology behavior, enrollment overlap, connection draining, job/run continuity and rollback limits. Cryptographic or storage migrations must use their approved forward/rollback procedure; irreversible changes require explicit approval.

### Phase 6: Capacity and endurance

Test expected and peak webhook, scan, lease, result, database, KMS, Vault and audit throughput. Retain throttling, queue depth, latency percentiles, resource ceilings, cost and saturation behavior. Failures must remain closed and bounded.

### Phase 7: Evidence review and approval

The qualification owner assembles the evidence package. Security, audit and recovery reviewers sign their sections. The independent approver records one of:

- `APPROVED` for the exact declared scope;
- `CONDITIONALLY_APPROVED` with explicit expiry and compensating controls; or
- `REJECTED` with blocking findings.

Only `APPROVED` may update project status to production qualified.

## Mandatory evidence package

Use [PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md](PRODUCTION_QUALIFICATION_EVIDENCE_TEMPLATE.md). At minimum retain:

- scope, environment, region, platform/provider versions and deployment profile;
- commit, release, image/chart/policy/schema/crypto-profile identities;
- approved IaC plan and effective least-privilege policies;
- sanitized commands and pass/fail summaries;
- negative-test and denial results;
- rotation/revocation and recovery timelines;
- audit-event identifiers and correlation table;
- performance, quota and cost observations;
- deviations, residual risks and expiry/retest date;
- proof that secrets/private keys/raw payloads were excluded; and
- named operator, security, audit, recovery and independent approvals.

Store the package in the approved immutable evidence system, not in this source repository when it contains restricted operational metadata.

## Stop conditions

Stop the qualification immediately if:

- a secret, token, private key, raw provider body or private scan evidence enters output;
- wrong tenant/role/resource authority succeeds;
- unknown, stale, failed or partial evidence is reported as success/GREEN;
- fallback activates after secure-provider failure;
- duplicate work or mutable history appears;
- revocation/expiry is ignored;
- audit correlation is unavailable for a privileged operation;
- rollback would destroy required verification/decryption authority; or
- cost, quota, safety or change-window bounds are exceeded.

Preserve safe diagnostics, revoke temporary authority, return the environment to its approved baseline, and record the failed attempt.

## Requalification triggers

Re-run the affected domain and integration phases after changes to:

- product release, image digest, chart, RuntimeClass/SCC, CNI or admission controller;
- cloud account/project/region, provider version, KMS/Vault/GitHub resource or IAM policy;
- certificate issuer, trust domain, cryptographic profile, key/secret version or revocation mechanism;
- PostgreSQL major version, topology, storage, backup/restore or failover configuration;
- OIDC/SAML issuer, audience, claims mapping, MFA/session policy or directory source;
- schema, migration, policy/rules bundle, evidence format or compatibility window; or
- audit, observability, retention, egress or incident-response control.

Emergency patches require retrospective qualification within the approved exception window.

## Current documentation gaps

The runbooks are ready to drive future testing, but execution remains blocked by unavailable approved infrastructure and several unbuilt production features. In particular:

- the evaluation OIDC/BFF path is built, but approved production OIDC/SAML client authentication, custody, gateway, lifecycle and HA must exist before its runbook can execute end to end;
- webhook-secret activation/revocation operations are built and locally qualified; live Vault/GitHub evidence remains unavailable;
- worker and collector credential uncertainty/quarantine are built and exercised through the exact evaluation profile under migrations 024 and 025; released deployment, broader provider denials and production operations remain unavailable;
- live Vault webhook-custody and Google result-signing qualification evidence is not retained; exact AWS imported-App KMS/GitHub positive gates have limited retained evidence, but denial, rotation/reimport, outage, audit and operational qualification remain open;
- production Kubernetes/OpenShift, PostgreSQL failover and air-gap evidence is not retained; and
- independent production approval has not occurred.

These are blockers to production qualification, not blockers to continuing cloud-free development.
