package policyeval

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/policyprofile"
)

func fixture() Request {
	at := time.Date(2026, 9, 22, 12, 0, 0, 0, time.UTC)
	f := model.Finding{ID: "finding-1", RuleID: "rsa", RuleVersion: "1.7.0", Scanner: "source", Algorithm: "RSA", Category: "asymmetric", QuantumRisk: true, Confidence: "HIGH", Detector: "go-ast-v3", EvidenceKind: "code", Location: model.Location{File: "fixture.go", Line: 1}, Parameters: &model.CryptographicParameters{KeySizeBits: 2048, Operation: model.OperationKeyGeneration, OperationConfidence: "HIGH"}}
	fs := policy.Annotate([]model.Finding{f})
	cov := model.Coverage{FilesDiscovered: 1, FilesScanned: 1}
	a := policy.Overall(fs, cov, 0)
	r := model.Report{SchemaVersion: "1.5.0", ToolVersion: "test", GeneratedAt: at, Target: "fixture", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}, Status: model.Red, Assessment: &a, Summary: map[model.Status]int{model.Red: 1, model.Yellow: 0, model.Green: 0, model.Gray: 0}, Findings: fs, CBOM: []model.Component{}, Coverage: cov}
	p := policyprofile.Profile{SchemaVersion: "1.0.0", ID: "example-policy", Version: "1", Name: "Example policy", Description: "Illustrative requirement, not a standard", Issuer: policyprofile.Issuer{ID: "example-org", Name: "Example", Type: policyprofile.AuthorityOrganization}, Mode: policyprofile.ModeEnforced, EffectiveAt: at.Add(-time.Hour), Source: policyprofile.Source{Title: "Organization policy", URI: "urn:example:policy", PublishedAt: at.Add(-time.Hour)}, Compatibility: policyprofile.Compatibility{EngineVersions: []string{"test"}, JobSchemaVersions: []string{LocalJobContext}, ReportSchemaVersions: []string{"1.5.0"}}, Rules: []policyprofile.Rule{{ID: "rsa-min", Title: "RSA minimum", Reference: "ORG-1", Selector: policyprofile.Selector{CryptoRules: []string{"rsa"}, Operations: []model.CryptoOperation{model.OperationKeyGeneration}}, Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 2048}, Violation: model.ComplianceDisallowed}}}
	d, _ := policyprofile.Digest(p)
	return Request{Profile: p, ExpectedProfileDigest: d, Report: r, At: at}
}
func bind(req *Request) { req.ExpectedProfileDigest, _ = policyprofile.Digest(req.Profile) }

func TestNPMHostedPreflightRequiresExactJobAndReportCapability(t *testing.T) {
	req := fixture()
	req.Profile.Compatibility.JobSchemaVersions = []string{"1.2.0"}
	req.Profile.Compatibility.ReportSchemaVersions = []string{"1.6.0"}
	bind(&req)
	rules := "sha256:" + strings.Repeat("a", 64)
	if err := PreflightHosted(t.Context(), req.Profile, req.ExpectedProfileDigest, "test", "1.2.0", rules, req.At); err != nil {
		t.Fatalf("compatible npm preflight rejected: %v", err)
	}
	if err := PreflightHosted(t.Context(), req.Profile, req.ExpectedProfileDigest, "test", "1.1.0", rules, req.At); err == nil {
		t.Fatal("older job version inherited npm report capability")
	}
	old := req.Profile
	old.Compatibility.ReportSchemaVersions = []string{"1.5.0"}
	digest, err := policyprofile.Digest(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := PreflightHosted(t.Context(), old, digest, "test", "1.2.0", rules, req.At); err == nil {
		t.Fatal("old report profile authorized npm acquisition")
	}
}

func TestFixedEvidenceTwoPolicies(t *testing.T) {
	req := fixture()
	before, _ := json.Marshal(req.Report)
	a, err := Evaluate(context.Background(), req)
	if err != nil || a.Outcome != Pass {
		t.Fatalf("2048: %v %+v", err, a)
	}
	if _, err := MarshalResult(a); err != nil {
		t.Fatal("valid result rejected", err)
	}
	bad := a
	bad.Mode = "PRODUCTION"
	if _, err := MarshalResult(bad); err == nil {
		t.Fatal("local result could claim production mode")
	}
	again, err := Evaluate(context.Background(), req)
	if err != nil || !reflect.DeepEqual(a, again) {
		t.Fatal("not deterministic")
	}
	req.Profile.Rules[0].Requirement.Minimum = 3072
	if _, err := Evaluate(context.Background(), req); !errors.Is(err, ErrInvalid) {
		t.Fatal("changed policy accepted under stale identity")
	}
	bind(&req)
	b, err := Evaluate(context.Background(), req)
	if err != nil || b.Outcome != Fail || b.Decisions[0].Reason != "BELOW_MINIMUM" || *b.Decisions[0].ObservedNumber != 2048 {
		t.Fatalf("3072: %v %+v", err, b)
	}
	after, _ := json.Marshal(req.Report)
	if string(before) != string(after) || a.EvidenceDigest != b.EvidenceDigest || a.ProfileDigest == b.ProfileDigest || req.Report.Status != model.Red {
		t.Fatal("evidence/posture mutated or identity not bound")
	}
}

func TestRequirementBoundaries(t *testing.T) {
	for _, kind := range []policyprofile.RequirementKind{policyprofile.RequirementMinimumKeyBits, policyprofile.RequirementMinimumKDFIterations, policyprofile.RequirementMinimumTagBits} {
		for _, n := range []int{0, 999, 1000, 1001} {
			t.Run(string(kind)+"/"+strconv.Itoa(n), func(t *testing.T) {
				r := fixture()
				r.Profile.Rules[0].Selector.Operations = nil
				r.Profile.Rules[0].Requirement = policyprofile.Requirement{Kind: kind, Minimum: 1000}
				bind(&r)
				p := &model.CryptographicParameters{Operation: model.OperationUnknown, OperationConfidence: "LOW"}
				switch kind {
				case policyprofile.RequirementMinimumKeyBits:
					p.KeySizeBits = n
				case policyprofile.RequirementMinimumKDFIterations:
					r.Report.Findings[0].RuleID = "pbkdf2"
					r.Profile.Rules[0].Selector.CryptoRules = []string{"pbkdf2"}
					bind(&r)
					p.PBKDF2Iterations = n
				case policyprofile.RequirementMinimumTagBits:
					r.Report.Findings[0].RuleID = "hmac"
					r.Profile.Rules[0].Selector.CryptoRules = []string{"hmac"}
					bind(&r)
					p.AuthenticationTagBits = n
				}
				r.Report.Findings[0].Parameters = p
				out, err := Evaluate(context.Background(), r)
				if err != nil {
					t.Fatal(err)
				}
				want := Pass
				if n == 0 {
					want = Unknown
				} else if n < 1000 {
					want = Fail
				}
				if out.Outcome != want {
					t.Fatalf("%d: %s", n, out.Outcome)
				}
			})
		}
	}
}

func TestSelectorsNeverUseMissingEvidenceAsNonApplicable(t *testing.T) {
	r := fixture()
	r.Report.Findings[0].Parameters.Operation = model.OperationUnknown
	out, err := Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Unknown {
		t.Fatal(out, err)
	}
	r.Profile.Rules[0].Selector.CryptoRules = []string{"hmac"}
	bind(&r)
	out, err = Evaluate(context.Background(), r)
	if err != nil || out.Outcome != NotApplicable {
		t.Fatal(out, err)
	}
	r = fixture()
	r.Report.Findings[0].Parameters.OperationConfidence = "MEDIUM"
	out, err = Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Unknown {
		t.Fatal(out, err)
	}
}

func TestFailClosedAndUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Request)
	}{
		{"expired", func(r *Request) { r.Profile.ExpiresAt = &r.At; bind(r) }},
		{"not effective", func(r *Request) { r.Profile.EffectiveAt = r.At.Add(time.Hour); bind(r) }},
		{"wrong engine", func(r *Request) { r.Profile.Compatibility.EngineVersions = []string{"wrong"}; bind(r) }},
		{"real job not preview", func(r *Request) { r.Profile.Compatibility.JobSchemaVersions = []string{"1.0.0"}; bind(r) }},
		{"legacy report", func(r *Request) { r.Report.SchemaVersion = "1.4.0" }},
		{"unknown policy digest", func(r *Request) { r.ExpectedProfileDigest = "md5:bad" }},
		{"report approval forgery", func(r *Request) { r.Report.Status = model.Green }},
		{"report future", func(r *Request) { r.Report.GeneratedAt = r.At.Add(time.Hour) }},
		{"duplicate finding", func(r *Request) { r.Report.Findings = append(r.Report.Findings, r.Report.Findings[0]) }},
		{"unsafe identifier", func(r *Request) { r.Report.Findings[0].ID = "<script>secret</script>" }},
		{"certificate unsupported", func(r *Request) {
			r.Profile.Rules[0].Requirement = policyprofile.Requirement{Kind: policyprofile.RequirementCertificateValidAtScan}
			bind(r)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fixture()
			tc.change(&r)
			out, err := Evaluate(context.Background(), r)
			if err == nil || out.EvaluatorVersion != "" {
				t.Fatal("invalid input emitted result")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Evaluate(ctx, fixture()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestSuppressionDoesNotExemptNewPolicy(t *testing.T) {
	r := fixture()
	r.Profile.Rules[0].Requirement.Minimum = 3072
	bind(&r)
	r.Report.Findings[0].Suppressed = true
	r.Report.Status = model.Gray
	r.Report.Summary[model.Red] = 0
	a := policy.Overall(r.Report.Findings, r.Report.Coverage, 0)
	r.Report.Assessment = &a
	out, err := Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Fail || !out.Decisions[0].PreviouslySuppressed {
		t.Fatal(out, err)
	}
}

func TestIncompleteCoverageCannotPass(t *testing.T) {
	r := fixture()
	r.Report.Coverage.FilesUnsupported = 1
	a := policy.Overall(r.Report.Findings, r.Report.Coverage, 0)
	r.Report.Assessment = &a
	out, err := Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Unknown || out.Decisions[0].Outcome != Pass {
		t.Fatal(out, err)
	}
	r.Profile.Rules[0].Requirement.Minimum = 3072
	bind(&r)
	out, err = Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Fail {
		t.Fatal(out, err)
	}
}

func TestStrictParsing(t *testing.T) {
	r := fixture()
	body, _ := json.Marshal(r.Report)
	if _, err := ParseReport(body); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{
		[]byte(strings.Replace(string(body), `"schema_version":"1.5.0"`, `"schema_version":"1.5.0","schema_version":"1.5.0"`, 1)),
		[]byte(strings.Replace(string(body), `"tool_version":"test"`, `"tool_version":"test","Tool_Version":"wrong"`, 1)),
		append(append([]byte(nil), body...), []byte(` {}`)...),
		[]byte(strings.Repeat("[", 66) + "0" + strings.Repeat("]", 66)),
	} {
		if _, err := ParseReport(b); err == nil {
			t.Fatal("ambiguous report accepted")
		}
	}
	p, _ := json.Marshal(r.Profile)
	if _, err := ParseProfile(p); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseProfile(append(p, []byte("bad")...)); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func FuzzStrictJSON(f *testing.F) {
	f.Add([]byte(`{"a":1}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 65536 {
			return
		}
		_ = strictJSON(b)
	})
}
