# ADR 0224: Minimized accepted-policy dashboard projection

Date: 2026-09-27
Status: accepted; implementation under local validation

## Context

ADR 0223 stores a hybrid-signed policy decision after the receiver verifies its signatures and independently recomputes it. The dashboard previously displayed built-in posture but no organization-policy result. Exposing the registered policy body or the complete decision matrix to ordinary dashboard readers would disclose potentially confidential rule text and selectors. Historical native results and imports have no equivalent decision.

## Decision

- Reuse the existing tenant- and role-authorized asset-detail, history and comparison reads; add no public write route or authorization capability.
- Project only reviewed scalar metadata from the accepted result and immutable registered-profile identity in a bounded SQL query. Never select the profile body, rule text, selectors, full signed envelope or decision matrix into the dashboard response.
- Report `EVALUATED` with a scoped PASS/FAIL/UNKNOWN/NOT_APPLICABLE result, exact profile identity/digest, evaluator, timestamp, coverage and conserved counts. Keep it separate from built-in PQC and classical status; a policy PASS is not PQC GREEN.
- Report `LEGACY_NOT_RECORDED` for historical native schema-1.0 evidence and `IMPORT_NOT_APPLICABLE` for external imports. A new policy-bound result with absent, malformed or inconsistent decision metadata fails closed rather than being relabelled legacy.
- Bump detail/history/comparison response schemas and regenerate the browser contract. Browser validation rejects unknown fields, inconsistent source/state and malformed counts; React only renders server decisions.

## Trust and compatibility

Signature verification and independent policy recomputation happen at atomic result acceptance, not on every dashboard read. The read relies on accepted-result immutability, forced RLS, organization-bearing joins and strict projection validation. A database administrator able to tamper with accepted rows remains outside this read-path integrity guarantee; audit/backup controls and production database qualification remain required. No database migration is needed because the decision is already stored in the versioned accepted envelope. Historical records are never backfilled or upgraded. Clients must negotiate the new response schemas.

## Limits

This is bounded visibility, not policy activation, multi-policy composition, positive quantum evidence, production workload identity or production qualification. The full policy remains available only through its separately authorized administrative/lease-bound paths. External imports do not gain a native policy decision by association.
