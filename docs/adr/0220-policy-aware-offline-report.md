# ADR 0220: Display bound selected-policy results in the main report

Date: 2026-09-22
Status: Accepted; local reporting portion of PQC-026A2.

## Decision

Normal digest-pinned local repository scans now render selected-policy requirements
inside `report.html`. The reader sees policy ID/version, rule/reference, required
value, observed value, outcome, explanation, source location and identity metadata.
The built-in assessment is explicitly labelled separately. PASS uses a neutral blue
marker and is not PQC GREEN. No new combined posture or multi-policy precedence is
invented in a renderer; JSON assessments remain unchanged.

Move the existing result DTO/schema/structural validator into `internal/policyresult`
so both evaluation and reporting consume one contract without an import cycle.
`policyeval` retains compatible Go aliases. Valid wire formats stay 1.0 (preview) and
1.1 (local scan); there is no report-schema or database migration.

Before rendering, validate the base report and policy result; require local scan
mode, exact canonical report digest and matching timestamps/coverage; check summary
and outcome conservation, duplicate decisions, known finding IDs and a complete
rule/finding matrix. Observed numeric/value fields and suppression flags must match
the associated report facts. Unknown or mismatched artifacts fail before publication.
This verifies association/coherence, not digital signatures or organizational approval.
The owned scan/evaluator composition remains the producer of policy decisions.

Target and policy text are escaped by html/template. No policy-reference URL is
fetched or made executable. Findings filters cannot hide policy rows from printing.
The display states local selection and unverified central approval explicitly.

## Limits

One selected policy only. `report.json` and `policy-evaluation.json` remain separate
machine-readable artifacts; HTML presents both. The standalone built-in JSON is not
silently relabelled as a combined organization assessment. SQLite/hosted history,
dashboard projection, authenticated profile resolution/activation, signed worker
receipts, multiple-policy composition and positive quantum qualification remain open.
Large-report performance, full accessibility and production qualification remain
separate from the local fixture/browser tests.
