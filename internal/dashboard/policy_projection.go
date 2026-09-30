package dashboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/policyresult"
)

const (
	PolicyEvaluated           = "EVALUATED"
	PolicyLegacyNotRecorded   = "LEGACY_NOT_RECORDED"
	PolicyImportNotApplicable = "IMPORT_NOT_APPLICABLE"
	maxPolicyProjectionBytes  = 4096
)

var ErrInvalidPolicyProjection = errors.New("dashboard: accepted policy projection is invalid")

type policyProjectionRecord struct {
	JobSchemaVersion      string    `json:"job_schema_version"`
	ResultSchemaVersion   string    `json:"result_schema_version"`
	ReportSchemaVersion   string    `json:"report_schema_version"`
	EnvelopeSchemaVersion string    `json:"envelope_schema_version"`
	SignatureProfile      string    `json:"signature_profile"`
	ReferenceID           string    `json:"reference_id"`
	ReferenceVersion      string    `json:"reference_version"`
	RegistryDigest        string    `json:"registry_digest"`
	ReportGeneratedAt     time.Time `json:"report_generated_at"`
	Decision              *struct {
		SchemaVersion       string                       `json:"schema_version"`
		Mode                string                       `json:"mode"`
		EvidenceTrust       string                       `json:"evidence_trust"`
		SelectionAuthority  string                       `json:"selection_authority"`
		Outcome             policyresult.Outcome         `json:"outcome"`
		ProfileID           string                       `json:"profile_id"`
		ProfileVersion      string                       `json:"profile_version"`
		ProfileDigest       string                       `json:"profile_digest"`
		EvaluatorVersion    string                       `json:"evaluator_version"`
		EvaluatedAt         time.Time                    `json:"evaluated_at"`
		EvidenceGeneratedAt time.Time                    `json:"evidence_generated_at"`
		CoverageComplete    *bool                        `json:"coverage_complete"`
		Summary             map[policyresult.Outcome]int `json:"summary"`
		DecisionTotal       *int                         `json:"decision_total"`
	} `json:"decision"`
}

// ProjectNativePolicy consumes only SQL-selected scalar metadata from an
// already accepted native result. The full policy and decision matrix never
// leave the database through this dashboard read path.
func ProjectNativePolicy(body []byte, observedAt time.Time) (PolicyAssessment, error) {
	if len(body) == 0 || len(body) > maxPolicyProjectionBytes || observedAt.IsZero() {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	var p policyProjectionRecord
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	if _, err := d.Token(); err != io.EOF || p.ResultSchemaVersion != p.EnvelopeSchemaVersion {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	if p.JobSchemaVersion == execution.JobSchemaVersion && p.ResultSchemaVersion == execution.ResultSchemaVersion {
		if p.Decision != nil || (p.ReportSchemaVersion != "1.4.0" && p.ReportSchemaVersion != "1.5.0") {
			return PolicyAssessment{}, ErrInvalidPolicyProjection
		}
		return PolicyAssessment{State: PolicyLegacyNotRecorded}, nil
	}
	validPolicyReport := (p.JobSchemaVersion == execution.PolicyJobSchemaVersion && p.ReportSchemaVersion == "1.5.0") || (p.JobSchemaVersion == execution.NPMJobSchemaVersion && p.ReportSchemaVersion == "1.6.0")
	if !validPolicyReport || p.ResultSchemaVersion != execution.PolicyResultSchemaVersion || p.SignatureProfile != execution.HybridSignatureProfile || p.Decision == nil {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	v := p.Decision
	if v.SchemaVersion != "1.3.0" || v.Mode != "HOSTED_SCAN" || v.EvidenceTrust != "LEASE_BOUND_NATIVE_SCAN" || v.SelectionAuthority != "AUTHENTICATED_JOB_LEASE" || v.EvaluatorVersion != "requirement-evaluator-v1" || v.ProfileID != p.ReferenceID || v.ProfileVersion != p.ReferenceVersion || v.ProfileDigest == "" || v.ProfileDigest != p.RegistryDigest || !recordIDPattern.MatchString(v.ProfileID) || len(v.ProfileVersion) < 1 || len(v.ProfileVersion) > 64 || strings.TrimSpace(v.ProfileVersion) != v.ProfileVersion || v.CoverageComplete == nil || v.DecisionTotal == nil || *v.DecisionTotal < 1 || *v.DecisionTotal > 25000 || v.EvaluatedAt.IsZero() || !v.EvaluatedAt.Equal(v.EvidenceGeneratedAt) || !v.EvaluatedAt.Equal(p.ReportGeneratedAt) || v.EvaluatedAt.After(observedAt) {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	if _, _, err := contentdigest.Parse(v.ProfileDigest); err != nil {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	for _, stamp := range []time.Time{v.EvaluatedAt, observedAt} {
		_, offset := stamp.Zone()
		if offset != 0 {
			return PolicyAssessment{}, ErrInvalidPolicyProjection
		}
	}
	if len(v.Summary) != 4 {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	counts := PolicyEvaluationCounts{Pass: v.Summary[policyresult.Pass], Fail: v.Summary[policyresult.Fail], Unknown: v.Summary[policyresult.Unknown], NotApplicable: v.Summary[policyresult.NotApplicable]}
	for _, key := range []policyresult.Outcome{policyresult.Pass, policyresult.Fail, policyresult.Unknown, policyresult.NotApplicable} {
		if _, ok := v.Summary[key]; !ok || v.Summary[key] < 0 || v.Summary[key] > 25000 {
			return PolicyAssessment{}, ErrInvalidPolicyProjection
		}
	}
	if counts.Pass+counts.Fail+counts.Unknown+counts.NotApplicable != *v.DecisionTotal {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	want := policyresult.NotApplicable
	switch {
	case counts.Fail > 0:
		want = policyresult.Fail
	case counts.Unknown > 0 || !*v.CoverageComplete:
		want = policyresult.Unknown
	case counts.Pass > 0:
		want = policyresult.Pass
	}
	if v.Outcome != want {
		return PolicyAssessment{}, ErrInvalidPolicyProjection
	}
	return PolicyAssessment{State: PolicyEvaluated, Evaluation: &PolicyEvaluation{Outcome: v.Outcome, ProfileID: v.ProfileID, ProfileVersion: v.ProfileVersion, ProfileDigest: v.ProfileDigest, EvaluatorVersion: v.EvaluatorVersion, EvaluatedAt: v.EvaluatedAt, CoverageComplete: *v.CoverageComplete, Counts: counts}}, nil
}

func ImportedPolicy() PolicyAssessment {
	return PolicyAssessment{State: PolicyImportNotApplicable}
}
