# PQCScan production qualification evidence template

Copy this template into the approved restricted evidence system for each exact qualification scope. Do not commit completed evidence here if it contains operational identifiers or restricted metadata.

## 1. Qualification identity

- Qualification ID:
- Domain/runbook:
- Environment and deployment profile:
- Account/project/subscription/cluster identifiers:
- Region/location/data residency:
- Start/end UTC:
- Qualification owner:
- Change/ticket reference:
- Evidence retention location and policy:

## 2. Immutable software and configuration

- Source commit:
- Release tag:
- OCI image digests by role:
- SBOM/provenance identifiers:
- Helm/chart/manifest versions and digests:
- Database schema/migration versions:
- Policy/rules/profile digests:
- Cryptographic profile and key/version identifiers:
- Provider/platform versions:
- Approved IaC plan/change-set identifier:

## 3. Identity and authority

- Administrator identity and roles:
- Workload identities and audiences:
- Provider identities and exact resources:
- Database roles/RLS scope:
- Effective IAM/Vault/GitHub/Kubernetes policies:
- Separation-of-duties reviewers:
- Temporary authority expiry and revocation confirmation:

Do not record credential, token, private-key, webhook-secret or raw assertion values.

## 4. Test execution

| Test ID | UTC | Sanitized command/procedure | Expected | Actual | Result | Evidence reference |
|---|---|---|---|---|---|---|
| | | | | | PASS/FAIL/BLOCKED | |

Record uncached cloud-free prerequisites, positive paths, negative authority, substitution, replay, expiry, revocation, downgrade, concurrency, quota, outage, recovery, upgrade and rollback tests.

## 5. Audit correlation

| PQCScan event/request ID | Provider/platform audit event ID | Operation/resource | UTC correlation | Reviewer |
|---|---|---|---|---|
| | | | | |

Record identifiers only. Do not copy provider request/response bodies, secrets, signatures or private scan evidence.

## 6. Rotation and revocation

- Old/new authority identifiers:
- Overlap start/end UTC:
- New issuance/activation proof:
- Old issuance stop proof:
- Old verification/retention requirement:
- Emergency revocation result:
- Rollback attempt/result:
- No-fallback confirmation:

## 7. Failure, recovery and upgrade

- Injected failure:
- Detection and alert UTC:
- Liveness/readiness behavior:
- Retry/queue/duplicate-work behavior:
- Recovery point/time achieved:
- Data/audit consistency result:
- Upgrade sequence and PDB/topology behavior:
- Rollback or forward-recovery result:

## 8. Capacity, quota and cost

- Expected and peak load:
- Latency percentiles:
- Provider/database quotas:
- Throttling/saturation behavior:
- Resource ceilings:
- Observed and forecast cost:
- Cost owner and alert thresholds:

## 9. Secret and evidence safety attestation

Confirm each item:

- [ ] No private-key body was ingested, exported, logged or attached.
- [ ] No bearer token, JWT, webhook secret, Vault token or cloud credential entered evidence.
- [ ] No raw provider body or private scan evidence entered logs/audit evidence.
- [ ] Sanitized output uses fixed classifications and approved identifiers only.
- [ ] Temporary credentials and test authority were revoked.
- [ ] Evidence storage access and retention were reviewed.

## 10. Findings and deviations

| ID | Severity | Description | Owner | Due/expiry | Blocking? | Compensating control |
|---|---|---|---|---|---|---|
| | | | | | yes/no | |

## 11. Scope decision

- Decision: `APPROVED` / `CONDITIONALLY_APPROVED` / `REJECTED`
- Exact approved scope:
- Explicit exclusions:
- Residual risks:
- Qualification expiry/retest date:
- Requalification triggers:

## 12. Approvals

- Platform operator / UTC:
- Qualification owner / UTC:
- Security reviewer / UTC:
- Audit reviewer / UTC:
- Recovery lead / UTC:
- Independent approver / UTC:

Production status documentation may change only after the completed evidence package is approved.
