package actionproposal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/sourcecontext"
)

func proposalReport(t testing.TB) model.Report {
	t.Helper()
	at := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	coverage := model.Coverage{FilesDiscovered: 2, FilesScanned: 2}
	findings := []model.Finding{
		{ID: "0000000000000001", RuleID: "md5", RuleVersion: "1.0.0", Scanner: "repository", Category: "hash", Algorithm: "MD5", Confidence: "HIGH", Detector: "go-ast-v4", EvidenceKind: "code", Location: model.Location{File: "sample_test.go", Line: 10}, Classical: &model.ClassicalAssessment{Status: model.Red, Reason: "MD5 requires review"}},
		{ID: "0000000000000002", RuleID: "md5", RuleVersion: "1.0.0", Scanner: "repository", Category: "hash", Algorithm: "MD5", Confidence: "HIGH", Detector: "go-ast-v4", EvidenceKind: "code", Location: model.Location{File: "sample.go", Line: 20}, Classical: &model.ClassicalAssessment{Status: model.Red, Reason: "MD5 requires review"}},
		{ID: "0000000000000003", RuleID: "go-crypto-rng-read", RuleVersion: "1.0.0", Scanner: "repository", Category: "randomness", Algorithm: "CSPRNG", Confidence: "HIGH", Detector: "go-ast-v5", EvidenceKind: "code", Location: model.Location{File: "sample.go", Line: 30}},
	}
	r := model.Report{SchemaVersion: "1.7.0", ToolVersion: "test", GeneratedAt: at,
		Target: "fixture", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository", LastScanned: at},
		Findings: findings, CBOM: []model.Component{}, Coverage: coverage,
		Summary: map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: len(findings)},
	}
	refreshProposalReport(t, &r)
	return r
}

func refreshProposalReport(t testing.TB, r *model.Report) {
	t.Helper()
	r.Summary = map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	for i := range r.Findings {
		r.Findings[i].Status = policy.QuantumStatus(r.Findings[i])
		assessment := policy.FindingAssessment(r.Findings[i])
		r.Findings[i].Assessment = &assessment
		if !r.Findings[i].Suppressed {
			r.Summary[r.Findings[i].Status]++
		}
	}
	r.Status = policy.Evaluate(r.Findings, r.Coverage, len(r.Errors))
	assessment := policy.Overall(r.Findings, r.Coverage, len(r.Errors))
	r.Assessment = &assessment
	context, err := sourcecontext.BuildCandidate(*r)
	if err != nil {
		t.Fatal(err)
	}
	r.SourceContext = &context
	body, err := json.Marshal(r)
	if err != nil || report.ValidateJSON(body) != nil {
		t.Fatal("proposal fixture is not a valid standalone report 1.7")
	}
}

func TestProposalKeepsRedFindingsForHumanReviewWithoutExemption(t *testing.T) {
	r := proposalReport(t)
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	body, err := MarshalCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseCandidate(body, r)
	if err != nil || got.SchemaVersion != SchemaVersion || got.Scope != Scope || got.Authority != Authority ||
		got.FindingCount != 3 || got.RedFindingCount != 2 || got.Withheld != 0 || len(got.Entries) != 2 ||
		got.Entries[0].FindingID != "0000000000000001" || got.Entries[1].FindingID != "0000000000000002" {
		t.Fatalf("review candidate contract changed: %+v %v", got, err)
	}
	for _, entry := range got.Entries {
		if entry.Disposition != DispositionReview || entry.Basis != BasisRedAssessment {
			t.Fatal("a RED finding received an exemption or non-review disposition")
		}
	}
	if bytes.Contains(body, []byte("sample_test.go")) || bytes.Contains(body, []byte("sample.go")) ||
		bytes.Contains(body, []byte("MD5")) || bytes.Contains(body, []byte("PRIVATE KEY")) ||
		bytes.Contains(body, []byte("action_applicability")) {
		t.Fatal("proposal disclosed source content or granted action authority")
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) || r.Assessment.Status != model.Red || r.Summary[model.Gray] != 3 {
		t.Fatal("proposal construction changed report findings, summary or posture")
	}
	// A test filename is a review label, never a reason to remove the finding.
	changed := proposalReport(t)
	changed.Findings[0].Location.File = "sample.go"
	refreshProposalReport(t, &changed)
	other, err := BuildCandidate(changed)
	if err != nil || other.RedFindingCount != 2 || !reflect.DeepEqual(got.Entries, other.Entries) || other.ReportDigest == got.ReportDigest {
		t.Fatal("filename change discounted RED or failed to rebind the report")
	}
	// A historical suppression flag is not an exemption from this separate
	// non-issuing review inventory.
	suppressed := proposalReport(t)
	suppressed.Findings[0].Suppressed = true
	refreshProposalReport(t, &suppressed)
	still, err := BuildCandidate(suppressed)
	if err != nil || still.RedFindingCount != 2 || !reflect.DeepEqual(got.Entries, still.Entries) {
		t.Fatal("suppression erased a RED review candidate")
	}
	incomplete := proposalReport(t)
	incomplete.Coverage.FilesFailed = 1
	refreshProposalReport(t, &incomplete)
	uncertain, err := BuildCandidate(incomplete)
	if err != nil || uncertain.RedFindingCount != 2 || uncertain.Authority != Authority {
		t.Fatal("incomplete coverage removed RED review candidates or claimed authority")
	}
}

func TestProposalRejectsForgeryAmbiguityAndOldReports(t *testing.T) {
	r := proposalReport(t)
	body, err := MarshalCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	for label, changed := range map[string][]byte{
		"duplicate key":    bytes.Replace(body, []byte(`"authority":"NONE"`), []byte(`"authority":"NONE","authority":"NONE"`), 1),
		"nested duplicate": bytes.Replace(body, []byte(`"finding_id":"0000000000000001"`), []byte(`"finding_id":"0000000000000001","finding_id":"0000000000000001"`), 1),
		"escaped key":      bytes.Replace(body, []byte(`"authority":"NONE"`), []byte(`"authority":"NONE","auth\u006frity":"NONE"`), 1),
		"unknown action":   bytes.Replace(body, []byte(`"authority":"NONE"`), []byte(`"authority":"NONE","action_applicability":"NOT_REQUIRED"`), 1),
		"private canary":   bytes.Replace(body, []byte(`"scope":"NON_ISSUING_REVIEW"`), []byte(`"scope":"PRIVATE KEY CANARY"`), 1),
		"changed count":    bytes.Replace(body, []byte(`"red_finding_count":2`), []byte(`"red_finding_count":1`), 1),
		"changed digest":   bytes.Replace(body, []byte(`"report_digest":"sha3-384:`), []byte(`"report_digest":"sha3-384:0`), 1),
		"reordered":        append([]byte(nil), body...),
		"two values":       append(append([]byte(nil), body...), []byte(` {}`)...),
		"invalid UTF-8":    append(append([]byte(nil), body...), 0xff),
		"oversized":        append(append([]byte(nil), body...), bytes.Repeat([]byte(" "), MaxProposalBytes)...),
	} {
		if label == "reordered" {
			var p Proposal
			if json.Unmarshal(changed, &p) != nil {
				t.Fatal("valid proposal fixture failed to decode")
			}
			p.Entries[0], p.Entries[1] = p.Entries[1], p.Entries[0]
			changed, _ = json.Marshal(p)
		}
		if bytes.Equal(changed, body) {
			t.Fatalf("mutation %s did not change the proposal", label)
		}
		if _, err := ParseCandidate(changed, r); err != ErrInvalid || strings.Contains(err.Error(), "PRIVATE KEY CANARY") {
			t.Fatalf("mutation %s was accepted or reflected: %v", label, err)
		}
	}
	var wrongDigest Proposal
	if json.Unmarshal(body, &wrongDigest) != nil {
		t.Fatal("valid proposal fixture failed to decode")
	}
	wrongDigest.ReportDigest = "sha3-384:" + strings.Repeat("0", 96)
	wrongDigestBody, err := json.Marshal(wrongDigest)
	if err != nil || bytes.Equal(wrongDigestBody, body) {
		t.Fatal("wrong-digest fixture did not change")
	}
	if _, err := ParseCandidate(wrongDigestBody, r); err != ErrInvalid {
		t.Fatal("well-formed but substituted report digest was admitted")
	}
	for name, mutate := range map[string]func(*model.Report){
		"forged build":       func(r *model.Report) { r.SourceContext.BuildSelection = "SELECTED" },
		"forged purpose":     func(r *model.Report) { r.SourceContext.Purpose = "PROTOCOL_REQUIRED" },
		"oversized report":   func(r *model.Report) { r.Target = strings.Repeat("x", maxReportBytes) },
		"private key marker": func(r *model.Report) { r.Findings[0].Evidence = "-----BEGIN PRIVATE KEY-----SYNTHETIC" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := proposalReport(t)
			mutate(&changed)
			if _, err := BuildCandidate(changed); err != ErrInvalid {
				t.Fatal("forged or oversized report produced an action proposal")
			}
		})
	}
	wrong := proposalReport(t)
	wrong.SchemaVersion = "1.5.0"
	wrong.SourceContext = nil
	if _, err := BuildCandidate(wrong); err != ErrInvalid {
		t.Fatal("old report version produced a production-action proposal")
	}
	copy := Schema()
	copy[0] = 'X'
	if bytes.Equal(copy, Schema()) {
		t.Fatal("schema was not defensively copied")
	}
}

func TestProposalBoundedOverflowAndEmptyReview(t *testing.T) {
	r := proposalReport(t)
	baseFinding := r.Findings[0]
	r.Findings = make([]model.Finding, MaxEntries+1)
	for i := range r.Findings {
		f := baseFinding
		f.ID = fmt.Sprintf("%016x", i)
		f.Location.File = fmt.Sprintf("file-%03d_test.go", i)
		r.Findings[i] = f
	}
	refreshProposalReport(t, &r)
	body, err := MarshalCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseCandidate(body, r)
	if err != nil || p.FindingCount != MaxEntries+1 || p.RedFindingCount != MaxEntries+1 ||
		len(p.Entries) != MaxEntries || p.Withheld != 1 || p.Entries[0].FindingID != "0000000000000000" ||
		p.Entries[MaxEntries-1].FindingID != "00000000000001ff" {
		t.Fatalf("review candidate overflow changed: %+v %v", p, err)
	}
	empty := proposalReport(t)
	for i := range empty.Findings {
		empty.Findings[i].Classical = nil
	}
	refreshProposalReport(t, &empty)
	emptyBytes, err := MarshalCandidate(empty)
	if err != nil || !bytes.Contains(emptyBytes, []byte(`"entries":[]`)) {
		t.Fatalf("empty review candidate contract changed: %v", err)
	}
	noRed, err := ParseCandidate(emptyBytes, empty)
	if err != nil || noRed.RedFindingCount != 0 || noRed.Authority != Authority || noRed.Scope != Scope {
		t.Fatal("empty proposal claimed production-action authority")
	}
}

func TestPinnedResticReviewProposalDoesNotDiscountTestMD5(t *testing.T) {
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/public_repositories/restic-v0.19.0-source/repo",
		Asset: model.Asset{ID: "restic-v0.19.0-source", Name: "restic v0.19.0 public source specimen", Type: "repository"}})
	if err != nil || len(r.Findings) != 59 || r.Classical == nil || r.Classical.Summary[model.Red] != 7 {
		t.Fatalf("pinned source observations changed: %v", err)
	}
	r.SchemaVersion = "1.7.0"
	context, err := sourcecontext.BuildCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	r.SourceContext = &context
	p, err := BuildCandidate(r)
	if err != nil || p.RedFindingCount != 7 || len(p.Entries) != 7 || p.FindingCount != 59 {
		t.Fatalf("review proposal discounted a pinned RED finding: %+v %v", p, err)
	}
	for _, entry := range p.Entries {
		if entry.Disposition != DispositionReview {
			t.Fatal("test-only MD5 was treated as an automatic exemption")
		}
	}
}
