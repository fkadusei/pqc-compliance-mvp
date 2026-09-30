# ADR 0229: Governed native npm root-pair producer

Date: 2026-09-30
Status: accepted; PQC-052D2C2 built and locally qualified with synthetic PostgreSQL evidence

## Context

ADR 0228 lets an explicitly compatible receiver validate report 1.6, but normal scans still emit 1.5. Merely enabling worker emission would let older runners lease a job they cannot complete, or let a missing/ambiguous root pair silently fall back to a report without the evidence the administrator requested. Report 1.6 also reaches the existing minimized policy dashboard read, which must recognize its exact job/report pairing without exposing unreviewed npm data.

## Decision

- A current organization administrator may set `npm_reconciliation_required: true` on the existing authenticated scan-job creation route. The control plane derives tenant, actor, asset/owner, registered policy and rules from governance as before; this boolean selects immutable job schema 1.2 for repository targets only. Job 1.2 requires a policy profile explicitly compatible with both job 1.2 and report 1.6. Ordinary and automatic discovery jobs remain schema 1.1.
- A runner advertises exact `policy_result_schema_version: "1.3.0"` plus `npm_reconciliation_schema_version: "1.0.0"`. PostgreSQL leases job 1.2 only through the new capability-gated method, with receiver compatibility for result 1.1 and reports 1.5/1.6. Older lease requests cannot select it. No tenant, target or policy authority comes from the capability body.
- The native repository scanner captures only successfully parsed, regular, non-symlink root `package.json` and `package-lock.json` bodies during its existing bounded read-only walk. It reuses D2B's exact comparison, projects only the minimized report-1.6 shape and discards the temporary bodies. An absent, unsafe, unsupported or over-limit pair or zero recognized direct claims fails job 1.2 before signing or upload; it cannot emit 1.5. A recorded `UNKNOWN` or `CONFLICT` is retained as evidence with one fixed scan error, so uncertainty prevents an otherwise false GREEN/complete-coverage claim rather than disappearing.
- Policy preflight checks the selected profile for job 1.2/report 1.6 before acquisition. The worker evaluates the final report and hybrid-signs report plus decision. The receiver accepts only the exact job-1.2/result-1.1/report-1.6 pairing and independently recomputes the policy decision under the active lease, signer, tenant and registered profile. Existing immutable PostgreSQL envelope storage needs no migration.
- The policy dashboard read recognizes job 1.2/report 1.6 to preserve its existing minimized policy outcome. It does not project `npm_reconciliation` or its package names/slots. An authorized comparison view remains C3. Local CLI/normal worker scans still emit 1.5 unless a governed job explicitly requires 1.6.

## Limits and rollout

The comparison is a signed runner assertion over target-controlled manifest/lock records, not proof of package installation, code execution, algorithm use or vulnerability. The receiver corroborates against the CBOM but cannot reconstruct the top-level slot independently; a compromised authorized runner could forge a coherent claim. The local test uses synthetic repositories, development identity/custody and disposable PostgreSQL, not production infrastructure. Release an accepting receiver and explicit compatibility/profile configuration before enabling administrator job 1.2 or upgraded runner leases. Do not add silent fallback, automatically upgrade historical jobs, or enable job 1.2 for TLS targets. `PQC-052D2C3` owns a bounded tenant/role/source-safe dashboard view; range/workspace/alias/peer resolution and independent corpus qualification remain separate.
