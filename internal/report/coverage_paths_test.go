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

func localCoverageFixture() *model.LocalCoveragePaths {
	return &model.LocalCoveragePaths{SchemaVersion: model.LocalCoveragePathsSchemaVersion,
		Scope: model.LocalCoveragePathsScope, TotalSkipped: 2, TotalIgnored: 2, Withheld: 1,
		Entries: []model.LocalCoveragePath{{Path: "README.md", Kind: model.LocalCoverageIgnored}}}
}

func TestLocalCoveragePathsWritesPrivateBoundedCompanion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "coverage-paths.json")
	if err := LocalCoveragePaths(path, localCoverageFixture()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("local coverage companion permissions changed")
	}
	body, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(body, []byte(`"withheld": 1`)) || !bytes.Contains(body, []byte(`"path": "README.md"`)) ||
		bytes.Contains(body, []byte("secret-token")) || bytes.Contains(body, []byte("/private/tmp")) {
		t.Fatal("local coverage companion content changed or leaked an unsafe path")
	}
	var decoded model.LocalCoveragePaths
	if err := json.Unmarshal(body, &decoded); err != nil || decoded.TotalSkipped != 2 || len(decoded.Entries) != 1 {
		t.Fatal("local coverage companion is not valid JSON")
	}
}

func TestLocalCoveragePathsRejectsForgedOrUnsafeDetail(t *testing.T) {
	root := t.TempDir()
	if err := LocalCoveragePaths(filepath.Join(root, "nil.json"), nil); err == nil {
		t.Fatal("nil local coverage detail admitted")
	}
	for i, mutate := range []func(*model.LocalCoveragePaths){
		func(d *model.LocalCoveragePaths) { d.SchemaVersion = "0.0.0" },
		func(d *model.LocalCoveragePaths) { d.Scope = "HOSTED" },
		func(d *model.LocalCoveragePaths) { d.TotalSkipped++ },
		func(d *model.LocalCoveragePaths) { d.TotalIgnored = 3 },
		func(d *model.LocalCoveragePaths) { d.Withheld = -1 },
		func(d *model.LocalCoveragePaths) { d.Entries[0].Path = "../escape.md" },
		func(d *model.LocalCoveragePaths) { d.Entries[0].Path = "secret-token.md" },
		func(d *model.LocalCoveragePaths) { d.Entries[0].Kind = "INVENTED" },
		func(d *model.LocalCoveragePaths) { d.Entries = append(d.Entries, d.Entries[0]); d.TotalSkipped++ },
		func(d *model.LocalCoveragePaths) { d.TotalIgnored = 0 },
		func(d *model.LocalCoveragePaths) {
			d.Entries = make([]model.LocalCoveragePath, model.LocalCoverageMaxEntries+1)
		},
	} {
		d := localCoverageFixture()
		mutate(d)
		path := filepath.Join(root, fmt.Sprintf("bad-%d.json", i))
		if err := LocalCoveragePaths(path, d); err == nil {
			t.Fatal("invalid local coverage detail admitted")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("invalid local coverage detail created an artifact")
		}
	}
}

func TestLocalCoveragePathsStayOutsideReportJSON(t *testing.T) {
	detail := localCoverageFixture()
	r := model.Report{SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "repository",
		Asset: model.Asset{ID: "sample", Name: "Sample", Type: "repository"}, Status: model.Gray,
		Summary: map[model.Status]int{model.Gray: 0}, Findings: []model.Finding{}, CBOM: []model.Component{},
		Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}, LocalCoveragePaths: detail}
	root := t.TempDir()
	jsonPath, htmlPath := filepath.Join(root, "report.json"), filepath.Join(root, "report.html")
	if err := JSON(jsonPath, r); err != nil {
		t.Fatal(err)
	}
	if err := HTML(htmlPath, r); err != nil {
		t.Fatal(err)
	}
	jsonBody, _ := os.ReadFile(jsonPath)
	htmlBody, _ := os.ReadFile(htmlPath)
	if bytes.Contains(jsonBody, []byte("coverage-paths")) || bytes.Contains(jsonBody, []byte("README.md")) ||
		!strings.Contains(string(htmlBody), `href="coverage-paths.json"`) || bytes.Contains(htmlBody, []byte("README.md")) {
		t.Fatal("local-only path details entered report JSON or HTML text")
	}
	r.LocalCoveragePaths = nil
	if err := HTML(filepath.Join(root, "ordinary.html"), r); err != nil {
		t.Fatal(err)
	}
	ordinary, _ := os.ReadFile(filepath.Join(root, "ordinary.html"))
	if bytes.Contains(ordinary, []byte("coverage-paths.json")) {
		t.Fatal("ordinary HTML linked an absent local companion")
	}
}

func TestLocalCoveragePathsSchemaMatchesDocumentedVersion(t *testing.T) {
	docs, err := os.ReadFile("../../docs/schema/coverage-paths.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var embedded, documented any
	if json.Unmarshal(localCoveragePathsSchema, &embedded) != nil || json.Unmarshal(docs, &documented) != nil ||
		!reflect.DeepEqual(embedded, documented) {
		t.Fatal("local coverage path schema drifted from documentation")
	}
	valid, err := json.Marshal(localCoverageFixture())
	if err != nil || ValidateLocalCoveragePathsJSON(valid) != nil {
		t.Fatal("valid local coverage path schema rejected")
	}
	for _, invalid := range [][]byte{
		[]byte(`{"schema_version":"1.0.0","scope":"LOCAL_OPT_IN_REPOSITORY","total_skipped":0,"total_intentionally_ignored":0,"withheld":0,"entries":[],"extra":"unsafe"}`),
		[]byte(`{"schema_version":"1.0.0","scope":"LOCAL_OPT_IN_REPOSITORY","total_skipped":1,"total_intentionally_ignored":1,"withheld":0,"entries":[{"path":"../escape.md","kind":"INTENTIONALLY_IGNORED"}]}`),
	} {
		if ValidateLocalCoveragePathsJSON(invalid) == nil {
			t.Fatal("invalid local coverage path JSON admitted")
		}
	}
}
