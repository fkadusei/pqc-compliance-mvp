package sourcecontext

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func sourceRoleReport() model.Report {
	findings := []model.Finding{
		{ID: "0000000000000001", Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v4", Location: model.Location{File: "sample_test.go", Line: 10}, Algorithm: "MD5", Status: model.Gray, SemanticFacts: []string{"role=runtime"}},
		{ID: "0000000000000002", Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v4", Location: model.Location{File: "cmd_debug.go", Line: 20}, Status: model.Gray},
		{ID: "0000000000000003", Scanner: "repository", EvidenceKind: "code", Detector: "javascript-tree-v1", Location: model.Location{File: "pretend_test.go", Line: 30}, Status: model.Gray},
		{ID: "0000000000000004", Scanner: "repository", EvidenceKind: "text", Detector: "go-ast-v4", Location: model.Location{File: "text_test.go", Line: 40}, Status: model.Gray},
		{ID: "0000000000000005", Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v4", Location: model.Location{File: "secret-token_test.go", Line: 50}, Status: model.Gray},
		{ID: "0000000000000006", Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-vforged", Location: model.Location{File: "forged_test.go", Line: 60}, Status: model.Gray},
	}
	return model.Report{SchemaVersion: "1.5.0", ToolVersion: "0.100.0", GeneratedAt: time.Now().UTC(),
		Asset: model.Asset{ID: "asset", Name: "Asset", Type: "repository"}, Status: model.Gray,
		Findings: findings, Summary: map[model.Status]int{model.Gray: len(findings)}}
}

func TestLocalGoTestRoleIsEvidenceNotPosture(t *testing.T) {
	r := sourceRoleReport()
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := AnnotateLocal(&r)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("local role annotation changed the signed report JSON")
	}
	if detail.FindingCount != 6 || detail.GoTestSourceCount != 1 || detail.UnresolvedCount != 5 ||
		detail.Withheld != 1 || len(detail.Entries) != 5 || r.Findings[0].LocalSourceRole == nil ||
		r.Findings[0].LocalSourceRole.Role != model.LocalRoleGoTestSource ||
		r.Findings[1].LocalSourceRole.Role != model.LocalRoleUnresolved ||
		r.Findings[4].LocalSourceRole != nil || r.Findings[5].LocalSourceRole.Role != model.LocalRoleUnresolved ||
		r.Status != model.Gray || len(r.Findings) != 6 {
		t.Fatal("Go source role was inferred too broadly or altered posture")
	}
	for _, entry := range detail.Entries {
		if entry.File == "secret-token_test.go" {
			t.Fatal("unsafe path entered local role preview")
		}
	}
	if _, err := AnnotateLocal(&r); err == nil {
		t.Fatal("local report was annotated twice")
	}
}

func TestLocalRoleRejectsUnboundedOrWrongSource(t *testing.T) {
	for _, mutate := range []func(*model.Report){
		func(r *model.Report) { r.Asset.Type = "tls-endpoint" },
		func(r *model.Report) { r.SchemaVersion = "1.4.0" },
		func(r *model.Report) { r.GeneratedAt = time.Time{} },
		func(r *model.Report) { r.ToolVersion = "" },
		func(r *model.Report) {
			r.Findings = make([]model.Finding, model.LocalSourceRolesMaxFindings+1)
		},
	} {
		r := sourceRoleReport()
		mutate(&r)
		if _, err := AnnotateLocal(&r); err == nil || r.LocalSourceRoles != nil {
			t.Fatal("invalid local role request was admitted")
		}
	}
}

func TestLocalRoleCapacityKeepsConservativeCounts(t *testing.T) {
	r := sourceRoleReport()
	r.Findings = make([]model.Finding, model.LocalSourceRolesMaxEntries+3)
	for i := range r.Findings {
		r.Findings[i] = model.Finding{ID: fmt.Sprintf("%016x", i), Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v4",
			Location: model.Location{File: fmt.Sprintf("file-%03d_test.go", i), Line: 1}}
	}
	detail, err := AnnotateLocal(&r)
	if err != nil || len(detail.Entries) != model.LocalSourceRolesMaxEntries || detail.Withheld != 3 ||
		detail.GoTestSourceCount != len(r.Findings) || detail.UnresolvedCount != 0 {
		t.Fatal("local role capacity changed source-role accounting")
	}
}
