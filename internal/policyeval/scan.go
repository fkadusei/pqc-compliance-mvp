package policyeval

import (
	"context"
	"encoding/json"
	"time"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/policyresult"
)

const LocalScanContext = policyresult.LocalScanContext

func emptyCompilationReport(version string, at time.Time) model.Report {
	cov := model.Coverage{}
	fs := []model.Finding{}
	a := policy.Overall(fs, cov, 0)
	return model.Report{SchemaVersion: engine.ReportSchemaVersion, ToolVersion: version, GeneratedAt: at, Asset: model.Asset{ID: "policy-compilation", Name: "Policy compilation", Type: "repository"}, Status: model.Gray, Assessment: &a, Summary: map[model.Status]int{model.Red: 0, model.Gray: 0, model.Green: 0, model.Yellow: 0}, Findings: fs, CBOM: []model.Component{}, Coverage: cov}
}

// Selection is an immutable copy of an explicitly digest-pinned local policy.
// It is not an administrator authorization or a hosted worker selection.
type Selection struct {
	profile        policyprofile.Profile
	digest         string
	toolVersion    string
	rulesetDigest  string
	rulesetVersion string
}

// Select validates before any target is scanned. Re-parsing owns all slices so
// target changes or caller mutation cannot replace policy after approval.
func Select(body []byte, expectedDigest, toolVersion string, at time.Time) (*Selection, error) {
	p, err := ParseProfile(body)
	if err != nil {
		return nil, err
	}
	d, err := policyprofile.Digest(p)
	if err != nil || d != expectedDigest {
		return nil, ErrInvalid
	}
	db, err := cryptodb.Load()
	if err != nil {
		return nil, ErrInvalid
	}
	rd, err := cryptodb.EmbeddedDigest()
	if err != nil {
		return nil, ErrInvalid
	}
	// Use an empty valid report to compile the complete supported profile without
	// target access. No preview result is retained or presented as a scan result.
	r := emptyCompilationReport(toolVersion, at)
	if _, err := evaluate(context.Background(), Request{Profile: p, ExpectedProfileDigest: d, Report: r, At: at}, LocalScanContext, rd); err != nil {
		return nil, err
	}
	return &Selection{profile: p, digest: d, toolVersion: toolVersion, rulesetDigest: rd, rulesetVersion: db.Version}, nil
}

// ScanRepository owns the scanner invocation; callers cannot supply a saved
// report and have it relabelled as newly collected evidence.
func (s *Selection) ScanRepository(ctx context.Context, req engine.RepositoryRequest) (model.Report, Result, error) {
	if s == nil || s.digest == "" {
		return model.Report{}, Result{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return model.Report{}, Result{}, err
	}
	if !policyprofile.ActiveAt(s.profile, time.Now().UTC()) {
		return model.Report{}, Result{}, ErrInvalid
	}
	e, err := engine.NewDefault(s.toolVersion)
	if err != nil {
		return model.Report{}, Result{}, ErrInvalid
	}
	r, err := e.ScanRepository(ctx, req)
	if err != nil {
		return model.Report{}, Result{}, err
	}
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	}
	if r.CBOM == nil {
		r.CBOM = []model.Component{}
	}
	result, err := evaluate(ctx, Request{Profile: s.profile, ExpectedProfileDigest: s.digest, Report: r, At: r.GeneratedAt}, LocalScanContext, s.rulesetDigest)
	if err != nil {
		return model.Report{}, Result{}, err
	}
	result.SchemaVersion = "1.2.0"
	// Export a defensive snapshot, never the mutable selection's owned slices.
	body, err := json.Marshal(s.profile)
	if err != nil {
		return model.Report{}, Result{}, ErrInvalid
	}
	snapshot, err := ParseProfile(body)
	if err != nil {
		return model.Report{}, Result{}, err
	}
	result.EvaluatedPolicy = &snapshot
	result.Mode = "LOCAL_SCAN"
	result.EvidenceTrust = "LOCAL_SCANNER_OBSERVATION"
	result.SelectionAuthority = "EXPLICIT_LOCAL_OPERATOR_DIGEST"
	result.RulesetDigest = s.rulesetDigest
	result.RulesetVersion = s.rulesetVersion
	if _, err := MarshalResult(result); err != nil {
		return model.Report{}, Result{}, err
	}
	return r, result, nil
}
