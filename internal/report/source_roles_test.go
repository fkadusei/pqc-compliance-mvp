package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func localSourceRolesFixture() *model.LocalSourceRoles {
	return &model.LocalSourceRoles{SchemaVersion: model.LocalSourceRolesSchemaVersion, Scope: model.LocalSourceRolesScope,
		ReportSchemaVersion: "1.5.0", ToolVersion: "0.100.0", ReportGeneratedAt: time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC),
		FindingCount: 2, GoTestSourceCount: 1, UnresolvedCount: 1, Entries: []model.LocalSourceRoleEntry{
			{FindingID: "0000000000000001", File: "a_test.go", Line: 1, Role: model.LocalRoleGoTestSource, Basis: model.LocalRoleBasisGoTestSuffix},
			{FindingID: "0000000000000002", File: "b.go", Line: 2, Role: model.LocalRoleUnresolved, Basis: model.LocalRoleBasisUnresolved},
		}}
}

func TestLocalSourceRolesCompanionIsPrivateAndSchemaBound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source-roles.json")
	if err := LocalSourceRoles(path, localSourceRolesFixture()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("local role companion permissions changed")
	}
	body, err := os.ReadFile(path)
	if err != nil || ValidateLocalSourceRolesJSON(body) != nil ||
		!bytes.Contains(body, []byte(`"go_test_source_count": 1`)) || bytes.Contains(body, []byte("PRIVATE KEY")) {
		t.Fatal("local role companion content or schema changed")
	}
	docs, err := os.ReadFile("../../docs/schema/source-roles.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var embedded, documented any
	if json.Unmarshal(localSourceRolesSchema, &embedded) != nil || json.Unmarshal(docs, &documented) != nil ||
		!reflect.DeepEqual(embedded, documented) {
		t.Fatal("local source-role schema drifted from documentation")
	}
}

func TestLocalSourceRolesRejectsForgedCountsRolesAndPaths(t *testing.T) {
	root := t.TempDir()
	if LocalSourceRoles(filepath.Join(root, "nil.json"), nil) == nil {
		t.Fatal("nil local role preview accepted")
	}
	for i, mutate := range []func(*model.LocalSourceRoles){
		func(d *model.LocalSourceRoles) { d.SchemaVersion = "0.0.0" },
		func(d *model.LocalSourceRoles) { d.Scope = "HOSTED" },
		func(d *model.LocalSourceRoles) { d.ReportSchemaVersion = "1.4.0" },
		func(d *model.LocalSourceRoles) { d.ReportGeneratedAt = time.Time{} },
		func(d *model.LocalSourceRoles) { d.ToolVersion = "unsafe value" },
		func(d *model.LocalSourceRoles) { d.FindingCount++ },
		func(d *model.LocalSourceRoles) { d.GoTestSourceCount++ },
		func(d *model.LocalSourceRoles) { d.Withheld++ },
		func(d *model.LocalSourceRoles) { d.Entries[0].FindingID = "forged-id" },
		func(d *model.LocalSourceRoles) { d.Entries[0].File = "secret-token_test.go" },
		func(d *model.LocalSourceRoles) { d.Entries[0].File = "a.go" },
		func(d *model.LocalSourceRoles) { d.Entries[0].Basis = model.LocalRoleBasisUnresolved },
		func(d *model.LocalSourceRoles) { d.Entries[0], d.Entries[1] = d.Entries[1], d.Entries[0] },
		func(d *model.LocalSourceRoles) { d.Entries[1].FindingID = d.Entries[0].FindingID },
	} {
		d := localSourceRolesFixture()
		mutate(d)
		path := filepath.Join(root, fmt.Sprintf("bad-%d.json", i))
		if LocalSourceRoles(path, d) == nil {
			t.Fatal("forged local role preview accepted")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("invalid local role preview wrote an artifact")
		}
	}
	if ValidateLocalSourceRolesJSON([]byte(`{"schema_version":"1.0.0","extra":"unsafe"}`)) == nil {
		t.Fatal("unknown local role JSON fields admitted")
	}
	valid, err := json.Marshal(localSourceRolesFixture())
	if err != nil {
		t.Fatal(err)
	}
	duplicate := bytes.Replace(valid, []byte(`"finding_count":2`), []byte(`"finding_count":2,"finding_count":2`), 1)
	if bytes.Equal(duplicate, valid) || ValidateLocalSourceRolesJSON(duplicate) == nil {
		t.Fatal("duplicate local role JSON key admitted")
	}
	if ValidateLocalSourceRolesJSON(append(valid, bytes.Repeat([]byte(" "), localSourceRolesMaxJSONBytes)...)) == nil {
		t.Fatal("oversized local role JSON admitted")
	}
	if ValidateLocalSourceRolesJSON(append(valid, 0xff)) == nil {
		t.Fatal("invalid UTF-8 local role JSON admitted")
	}
}

func TestLocalSourceRolesMaximumEntriesFitByteLimit(t *testing.T) {
	detail := localSourceRolesFixture()
	detail.FindingCount = model.LocalSourceRolesMaxEntries
	detail.GoTestSourceCount = 0
	detail.UnresolvedCount = detail.FindingCount
	detail.Entries = make([]model.LocalSourceRoleEntry, detail.FindingCount)
	for i := range detail.Entries {
		detail.Entries[i] = model.LocalSourceRoleEntry{FindingID: fmt.Sprintf("%016x", i),
			File: fmt.Sprintf("f%03d%s.go", i, strings.Repeat("a", 185)), Line: 1,
			Role: model.LocalRoleUnresolved, Basis: model.LocalRoleBasisUnresolved}
	}
	path := filepath.Join(t.TempDir(), "source-roles.json")
	if err := LocalSourceRoles(path, detail); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil || len(body) > localSourceRolesMaxJSONBytes || ValidateLocalSourceRolesJSON(body) != nil {
		t.Fatal("valid maximum-entry local role companion exceeded its byte budget")
	}
}

func TestLocalSourceRoleAnnotationsStayOutsideSignedJSON(t *testing.T) {
	detail := localSourceRolesFixture()
	r := model.Report{SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(),
		Asset: model.Asset{ID: "asset", Name: "Asset", Type: "repository"}, Status: model.Gray,
		Summary: map[model.Status]int{model.Gray: 1},
		Findings: []model.Finding{{ID: "0000000000000001", Algorithm: "MD5", Status: model.Gray,
			Location:        model.Location{File: "a_test.go", Line: 1},
			LocalSourceRole: &model.LocalSourceRoleEvidence{Role: model.LocalRoleGoTestSource, Basis: model.LocalRoleBasisGoTestSuffix}}},
		LocalSourceRoles: detail}
	body, err := json.Marshal(r)
	if err != nil || bytes.Contains(body, []byte("source_roles")) || bytes.Contains(body, []byte("local_source_role")) ||
		bytes.Contains(body, []byte("GO_TEST_SOURCE")) {
		t.Fatal("local source-role evidence entered signed report JSON")
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := HTML(path, r); err != nil {
		t.Fatal(err)
	}
	html, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(html, []byte(`href="source-roles.json"`)) ||
		!bytes.Contains(html, []byte("Go test file under standard Go tooling")) {
		t.Fatal("local role HTML presentation missing")
	}
}
