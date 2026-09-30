package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/dashboard"
)

// Only a bounded, reviewed set of scalar decision metadata crosses the
// database-to-dashboard boundary. Rule text, selectors and the full profile
// remain in the tenant-isolated source records.
const dashboardPolicyProjectionSQL = `SELECT sr.job_id,sr.accepted_at,jsonb_build_object(
	'job_schema_version',sj.job_schema_version,
	'result_schema_version',sr.result_schema_version,
	'report_schema_version',sr.report_schema_version,
	'envelope_schema_version',sr.envelope_json->>'schema_version',
	'signature_profile',sr.signature_profile,
	'reference_id',sj.job_json->'policy'->>'name',
	'reference_version',sj.job_json->'policy'->>'version',
	'registry_digest',pp.digest,
	'report_generated_at',sr.report_json->>'generated_at',
	'decision',CASE WHEN sr.result_schema_version='1.1.0' THEN jsonb_build_object(
		'schema_version',sr.envelope_json->'policy_decision'->>'schema_version',
		'mode',sr.envelope_json->'policy_decision'->>'mode',
		'evidence_trust',sr.envelope_json->'policy_decision'->>'evidence_trust',
		'selection_authority',sr.envelope_json->'policy_decision'->>'selection_authority',
		'outcome',sr.envelope_json->'policy_decision'->>'outcome',
		'profile_id',sr.envelope_json->'policy_decision'->>'profile_id',
		'profile_version',sr.envelope_json->'policy_decision'->>'profile_version',
		'profile_digest',sr.envelope_json->'policy_decision'->>'profile_digest',
		'evaluator_version',sr.envelope_json->'policy_decision'->>'evaluator_version',
		'evaluated_at',sr.envelope_json->'policy_decision'->>'evaluated_at',
		'evidence_generated_at',sr.envelope_json->'policy_decision'->>'evidence_generated_at',
		'coverage_complete',sr.envelope_json->'policy_decision'->'coverage_complete',
		'summary',sr.envelope_json->'policy_decision'->'summary',
		'decision_total',jsonb_array_length(sr.envelope_json->'policy_decision'->'decisions')
	) ELSE NULL END
) FROM scan_results sr
JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id
LEFT JOIN policy_profiles pp ON pp.organization_id=sj.organization_id
	AND pp.id=sj.job_json->'policy'->>'name' AND pp.version=sj.job_json->'policy'->>'version'
WHERE sr.organization_id=$1 AND sj.asset_id=$2 AND sr.job_id=ANY($3::text[])`

func loadDashboardNativePolicies(ctx context.Context, tx *sql.Tx, organizationID, assetID string, expected map[string]time.Time) (map[string]dashboard.PolicyAssessment, error) {
	if len(expected) == 0 || len(expected) > dashboard.MaximumLimit {
		return nil, dashboard.ErrInvalidQuery
	}
	ids := make([]string, 0, len(expected))
	for id, observedAt := range expected {
		if !organizationIDPattern.MatchString(id) || observedAt.IsZero() {
			return nil, dashboard.ErrInvalidQuery
		}
		ids = append(ids, id)
	}
	rows, err := tx.QueryContext(ctx, dashboardPolicyProjectionSQL, organizationID, assetID, ids)
	if err != nil {
		return nil, fmt.Errorf("dashboard policy projection: query: %w", err)
	}
	defer rows.Close()
	result := make(map[string]dashboard.PolicyAssessment, len(expected))
	for rows.Next() {
		var id string
		var acceptedAt time.Time
		var body []byte
		if err := rows.Scan(&id, &acceptedAt, &body); err != nil {
			return nil, fmt.Errorf("dashboard policy projection: scan: %w", err)
		}
		want, ok := expected[id]
		if !ok || !acceptedAt.Equal(want) || result[id].State != "" {
			return nil, errors.New("dashboard policy projection: evidence identity changed")
		}
		value, err := dashboard.ProjectNativePolicy(body, acceptedAt.UTC())
		if err != nil {
			return nil, errors.New("dashboard policy projection: accepted decision metadata is invalid")
		}
		result[id] = value
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("dashboard policy projection: read: %w", err)
	}
	if len(result) != len(expected) {
		return nil, errors.New("dashboard policy projection: accepted evidence is missing")
	}
	return result, nil
}
