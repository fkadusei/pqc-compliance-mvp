# ADR 0230: Minimized accepted npm comparison in asset detail

Date: 2026-10-01
Status: accepted; PQC-052D2C3 built and locally tested

## Context

Job 1.2 produces a hybrid-signed report 1.6 containing a target-controlled npm root manifest/lock comparison, but the existing dashboard omitted it. Exposing the entire report or lockfile data to ordinary readers would disclose unreviewed metadata and invite confusion between recorded versions, installed packages, cryptographic use and posture. Historical native scans and external imports have no equivalent native comparison. Review also found that the receiver needed to require the producer's fixed incomplete-evidence marker whenever a signed comparison is UNKNOWN or CONFLICT; otherwise a coherent but forged report could carry uncertainty alongside GREEN.

## Decision

- Keep the existing organization/role-authorized asset-detail route and forced-RLS repeatable-read tenant transaction. Add no public endpoint, new database table, browser database access, or new authorization capability. Asset detail schema 1.4 requires an `npm_reconciliation` assessment on latest evidence.
- For report 1.6, require the stored job/result/report versions to be exactly 1.2/1.1/1.6 and validate the complete accepted report again before projection. Return only safe scalar claims: package name, scope, requested/root/top-level recorded versions, count of other versions, fixed comparison state/reason, total/counts and at most 100 sorted items. Never project raw source, registry URLs, integrity strings, install scripts, local paths, top-level slot strings, full signed envelopes, policy text or private material. Truncation is explicit; it cannot imply complete visibility.
- Return `LEGACY_NOT_RECORDED` for valid historical native reports and `IMPORT_NOT_APPLICABLE` for external evidence. An incoherent new native record fails closed; it is never silently relabelled legacy. The existing policy assessment remains separate and must still be present on job-1.2 evidence.
- The browser strictly checks schema, source/trust/state agreement, conserved totals, bounded sorted items, reason/field coherence and partial visibility for unresolved claims. React renders escaped text in a separate accessible comparison surface, with no status-color reuse, package links, posture computation or claim of installation/runtime use. Fixture data is explicitly synthetic.
- The report receiver requires exactly one fixed incomplete scan-error marker when any claim is UNKNOWN or CONFLICT and none when all match. Existing deterministic assessment validation then denies a false GREEN with unresolved npm evidence. The normal producer already emits that marker.

## Limits and rollout

Signature verification and policy recomputation occur at acceptance, not on every read. The dashboard relies on accepted-result immutability and forced RLS; a privileged database administrator who forges internally consistent accepted rows remains outside this read-path guarantee. A matching lock record is target-controlled metadata, not installed-state, algorithm-use or vulnerability proof. This slice projects only the latest asset-detail evidence; history/comparison and claim pagination are deferred. The bound 100-item view labels truncation; authorized full-detail pagination requires a separate contract. Local browser fixtures and disposable PostgreSQL do not establish production qualification or scanner ecosystem accuracy.

Asset-detail 1.4 is a breaking response-version change for clients that correctly require 1.3. Roll out the accepting API/BFF contract and the matching generated browser artifact together under the existing matched-web release process; do not silently relabel 1.3 or allow a stale browser to guess missing npm state. Mixed-version/rollback behavior requires release qualification before production deployment.
