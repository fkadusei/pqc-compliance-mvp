package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/sourcecontext"
)

func sourceContextReportFixture(t testing.TB) model.Report {
	t.Helper()
	r := npmReportFixture()
	r.SchemaVersion = "1.7.0"
	r.NPMReconciliation = nil
	f := model.Finding{ID: "0000000000000001", RuleID: "md5", RuleVersion: "1.0.0", Scanner: "repository",
		Category: "hash", Algorithm: "MD5", Confidence: "HIGH", Detector: "go-ast-v6", EvidenceKind: "code",
		Location: model.Location{File: "internal/hash_test.go", Line: 12}}
	f.Status = policy.QuantumStatus(f)
	assessment := policy.FindingAssessment(f)
	f.Assessment = &assessment
	r.Findings = []model.Finding{f}
	r.Status = policy.Evaluate(r.Findings, r.Coverage, 0)
	overall := policy.Overall(r.Findings, r.Coverage, 0)
	r.Assessment = &overall
	r.Summary = map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	r.Summary[f.Status]++
	context, err := sourcecontext.BuildCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	r.SourceContext = &context
	return r
}

func contextJSON(t *testing.T, r model.Report) []byte {
	t.Helper()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestSourceContextReport17IsReceiverFirstAndNonAuthoritative(t *testing.T) {
	r := sourceContextReportFixture(t)
	body := contextJSON(t, r)
	if err := ValidateJSON(body); err != nil {
		t.Fatalf("strict report 1.7 context rejected: %v", err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := JSON(path, r); err != nil {
		t.Fatalf("standalone report 1.7 writer rejected validated context: %v", err)
	}
	written, err := os.ReadFile(path)
	if err != nil || ValidateJSON(written) != nil {
		t.Fatal("standalone report 1.7 writer did not preserve the contract")
	}
	duplicate := bytes.Replace(body, []byte(`"go_test_source_count":1`), []byte(`"go_test_source_count":0,"go_test_source_count":1`), 1)
	if bytes.Equal(duplicate, body) || ValidateJSON(duplicate) == nil {
		t.Fatal("report 1.7 admitted a duplicate context key")
	}
	for _, tc := range []struct{ name, old, duplicate string }{
		{"entry ID", `"finding_id":"0000000000000001"`, `"finding_id":"0000000000000001","finding_id":"0000000000000001"`},
		{"entry role", `"source_role":"GO_TEST_SOURCE"`, `"source_role":"GO_TEST_SOURCE","source_role":"GO_TEST_SOURCE"`},
		{"entry basis", `"basis":"GO_AST_TEST_FILE_SUFFIX"`, `"basis":"GO_AST_TEST_FILE_SUFFIX","basis":"GO_AST_TEST_FILE_SUFFIX"`},
		{"nested location", `"file":"internal/hash_test.go"`, `"file":"internal/hash_test.go","file":"internal/hash_test.go"`},
	} {
		t.Run("duplicate "+tc.name, func(t *testing.T) {
			changed := bytes.Replace(body, []byte(tc.old), []byte(tc.duplicate), 1)
			if bytes.Equal(changed, body) || ValidateJSON(changed) == nil {
				t.Fatal("report 1.7 admitted a duplicate nested key")
			}
		})
	}
	privatePath := bytes.Replace(body, []byte(`"source_role":"GO_TEST_SOURCE"`),
		[]byte(`"file":"PRIVATE KEY CANARY","source_role":"GO_TEST_SOURCE"`), 1)
	if bytes.Equal(privatePath, body) || ValidateJSON(privatePath) == nil {
		t.Fatal("report 1.7 admitted an extra target path in source context")
	}
	if ValidateJSON(append(body, bytes.Repeat([]byte(" "), 16<<20)...)) == nil {
		t.Fatal("unbounded report 1.7 JSON was admitted")
	}
	contextBody, err := json.Marshal(r.SourceContext)
	if err != nil || bytes.Contains(contextBody, []byte("hash_test.go")) || bytes.Contains(contextBody, []byte("MD5")) ||
		bytes.Contains(contextBody, []byte("PRIVATE KEY")) || r.SourceContext.BuildSelection != model.FindingSourceContextUnverified ||
		r.SourceContext.Purpose != model.FindingSourceContextUnverified || r.Summary[r.Findings[0].Status] != 1 {
		t.Fatal("source context leaked source data or changed the existing finding count")
	}
	for _, mutate := range []func(*model.Report){
		func(r *model.Report) { r.SourceContext = nil },
		func(r *model.Report) { r.SourceContext.GoTestSourceCount++ },
		func(r *model.Report) { r.SourceContext.Entries[0].FindingID = "0000000000000002" },
		func(r *model.Report) { r.SourceContext.Entries[0].SourceRole = "PRODUCTION" },
		func(r *model.Report) { r.SourceContext.BuildSelection = "SELECTED" },
		func(r *model.Report) { r.SourceContext.Purpose = "PROTOCOL_REQUIRED" },
		func(r *model.Report) { r.Asset.Type = "tls-endpoint" },
		func(r *model.Report) { r.Findings[0].Location.File = "prod.go" },
	} {
		changed := sourceContextReportFixture(t)
		mutate(&changed)
		if err := ValidateJSON(contextJSON(t, changed)); err == nil {
			t.Fatal("forged report 1.7 source/build/purpose evidence was accepted")
		}
	}
}

func TestSourceContextCountsSuppressedEvidenceButNotActiveSummary(t *testing.T) {
	r := sourceContextReportFixture(t)
	active := *r.SourceContext
	if r.Summary[r.Findings[0].Status] != 1 {
		t.Fatal("fixture needs one active finding")
	}
	r.Findings[0].Suppressed = true
	r.Summary[r.Findings[0].Status] = 0
	r.Status = policy.Evaluate(r.Findings, r.Coverage, 0)
	overall := policy.Overall(r.Findings, r.Coverage, 0)
	r.Assessment = &overall
	context, err := sourcecontext.BuildCandidate(r)
	if err != nil || !reflect.DeepEqual(active, context) || context.FindingCount != 1 ||
		context.GoTestSourceCount != 1 || r.Summary[r.Findings[0].Status] != 0 {
		t.Fatal("suppression changed source evidence or left an active summary count")
	}
	r.SourceContext = &context
	if err := ValidateJSON(contextJSON(t, r)); err != nil {
		t.Fatalf("valid suppressed report 1.7 was rejected: %v", err)
	}
}

func TestReport17StrictJSONDepthBoundary(t *testing.T) {
	for _, depth := range []int{64, 65} {
		body := append(bytes.Repeat([]byte{'['}, depth), []byte("null")...)
		body = append(body, bytes.Repeat([]byte{']'}, depth)...)
		err := strictUniqueJSON(body, 16<<20, 64, 200000)
		if depth == 64 && err != nil || depth == 65 && err == nil {
			t.Fatalf("depth %d: unexpected strict JSON result: %v", depth, err)
		}
	}
}

func TestOldReportVersionsRejectSourceAndActionClaims(t *testing.T) {
	valid := sourceContextReportFixture(t)
	old := valid
	old.SchemaVersion = "1.5.0"
	if ValidateJSON(contextJSON(t, old)) == nil {
		t.Fatal("report 1.5 accepted source context")
	}
	oldNPM := npmReportFixture()
	oldNPM.SourceContext = valid.SourceContext
	if ValidateJSON(contextJSON(t, oldNPM)) == nil {
		t.Fatal("report 1.6 accepted source context")
	}
	old14 := sourceContextReportFixture(t)
	old14.SchemaVersion = "1.4.0"
	old14.Assessment = nil
	old14.Findings = append([]model.Finding(nil), old14.Findings...)
	old14.Findings[0].Assessment = nil
	if ValidateJSON(contextJSON(t, old14)) == nil {
		t.Fatal("report 1.4 accepted source context")
	}
	combined := sourceContextReportFixture(t)
	combined.NPMReconciliation = npmReportFixture().NPMReconciliation
	if ValidateJSON(contextJSON(t, combined)) == nil {
		t.Fatal("report 1.7 silently combined npm 1.6 evidence")
	}
	old.SourceContext = nil
	if ValidateJSON(contextJSON(t, old)) != nil {
		t.Fatal("legacy report without source context stopped working")
	}
	for _, field := range []string{`"source_role":"GO_TEST_SOURCE",`, `"action_applicability":"NOT_REQUIRED",`} {
		for _, version := range []string{"1.5.0", "1.7.0"} {
			r := sourceContextReportFixture(t)
			r.SchemaVersion = version
			if version == "1.5.0" {
				r.SourceContext = nil
			}
			body := contextJSON(t, r)
			forged := bytes.Replace(body, []byte(`"rule_id":`), append([]byte(field), []byte(`"rule_id":`)...), 1)
			if bytes.Equal(forged, body) || ValidateJSON(forged) == nil {
				t.Fatal("legacy or new report admitted ungoverned per-finding authority")
			}
		}
	}
}
