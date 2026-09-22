package scanquality

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

type repositoryFixture struct {
	ID        string           `json:"id"`
	Rationale string           `json:"rationale"`
	Files     []Case           `json:"files"`
	Observed  repositoryCounts `json:"observed"`
}
type repositoryCounts struct {
	Findings            int `json:"findings"`
	TruePositives       int `json:"true_positives"`
	FalsePositives      int `json:"false_positives"`
	FalseNegatives      int `json:"false_negatives"`
	ParameterChecks     int `json:"parameter_checks"`
	ParameterCorrect    int `json:"parameter_correct"`
	Declarations        int `json:"declarations"`
	DeclarationsCorrect int `json:"declarations_correct"`
}

func validateRepositoryFixture(f repositoryFixture) bool {
	if f.ID == "" || f.Rationale == "" || len(f.Files) < 2 || len(f.Files) > 16 {
		return false
	}
	seen := map[string]bool{}
	total := 0
	for _, file := range f.Files {
		p := file.Filename
		if !fs.ValidPath(p) || p == "." || strings.ContainsAny(p, "\\:\x00<>\"|?*") || seen[strings.ToLower(p)] {
			return false
		}
		for _, part := range strings.Split(p, "/") {
			if strings.TrimRight(part, ". ") != part {
				return false
			}
		}
		seen[strings.ToLower(p)] = true
		total += len(file.Source)
		if total > 256*1024 {
			return false
		}
		file.Filename = filepath.Base(p)
		file.SourceKind = "original-synthetic"
		if validateCorpus(Corpus{SchemaVersion: "1.0.0", Version: "1.2.1", Provenance: "original", ReviewStatus: "author-reviewed", Scope: "multi-file", Cases: []Case{file}}) != nil {
			return false
		}
	}
	return true
}

func TestRepositoryShapedGroundTruth(t *testing.T) {
	body, err := os.ReadFile("testdata/repositories.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []repositoryFixture
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&fixtures); err != nil {
		t.Fatal(err)
	}
	if d.Decode(new(any)) != io.EOF || len(fixtures) != 3 {
		t.Fatal("invalid repository fixture catalog")
	}
	for _, fixture := range fixtures {
		t.Run(fixture.ID, func(t *testing.T) {
			if !validateRepositoryFixture(fixture) {
				t.Fatal("unsafe or invalid repository fixture")
			}
			root := t.TempDir()
			for _, file := range fixture.Files {
				p := filepath.Join(root, filepath.FromSlash(file.Filename))
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(file.Source), 0600); err != nil {
					t.Fatal(err)
				}
			}
			e, err := engine.NewDefault("quality-test")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			r, err := e.ScanRepository(ctx, engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: fixture.ID, Name: fixture.ID, Type: "repository"}})
			if err != nil || len(r.Errors) != 0 {
				t.Fatal("repository fixture collection failed")
			}
			var total repositoryCounts
			known := map[string]bool{}
			for _, file := range fixture.Files {
				known[file.Filename] = true
				var findings []model.Finding
				for _, f := range r.Findings {
					if filepath.ToSlash(f.Location.File) == file.Filename {
						findings = append(findings, f)
					}
				}
				s := score(file, findings).Counts
				total.Findings += s.Observed
				total.TruePositives += s.TruePositives
				total.FalsePositives += s.FalsePositives
				total.FalseNegatives += s.FalseNegatives
				total.ParameterChecks += s.ParameterChecks
				total.ParameterCorrect += s.ParameterCorrect
				if file.Declarations != nil {
					var declarations []model.Component
					for _, c := range r.CBOM {
						if c.Type == "crypto-library-dependency" && filepath.ToSlash(c.Path) == file.Filename {
							declarations = append(declarations, c)
						}
					}
					m := scoreDeclarations(file, declarations)
					total.DeclarationsCorrect += m.Correct
				}
			}
			for _, f := range r.Findings {
				if !known[filepath.ToSlash(f.Location.File)] {
					t.Fatal("finding outside fixture file set")
				}
			}
			for _, c := range r.CBOM {
				if c.Type == "crypto-library-dependency" {
					total.Declarations++ // Count unexpected declarations even in a known non-manifest file.
					if !known[filepath.ToSlash(c.Path)] {
						t.Fatal("declaration outside fixture file set")
					}
				}
			}
			if !reflect.DeepEqual(total, fixture.Observed) {
				t.Fatalf("observed checkpoint changed: got %+v want %+v; review source oracle, never hide a scanner defect", total, fixture.Observed)
			}
			t.Logf("findings=%d expected-matches=%d parameter-checks=%d parameter-correct=%d declarations=%d declarations-correct=%d; author-reviewed synthetic repository only", total.Findings, total.TruePositives, total.ParameterChecks, total.ParameterCorrect, total.Declarations, total.DeclarationsCorrect)
		})
	}
}

func TestRepositoryFixtureRejectsEscapesAndDuplicates(t *testing.T) {
	valid := func() repositoryFixture {
		return repositoryFixture{ID: "test", Rationale: "test", Files: []Case{
			{ID: "first", Profile: "go-stdlib", Filename: "first.go", Source: "package first\n", Expected: []Expected{}, Rationale: "No crypto"},
			{ID: "second", Profile: "go-stdlib", Filename: "second.go", Source: "package second\n", Expected: []Expected{}, Rationale: "No crypto"},
		}}
	}
	if !validateRepositoryFixture(valid()) {
		t.Fatal("valid control rejected")
	}
	for _, bad := range []string{"../outside.go", "/outside.go", "a/../../outside.go", "C:/outside.go", "a\\outside.go", "a//b.go", "a/./b.go", "a./b.go", "a /b.go"} {
		f := valid()
		f.Files[0].Filename = bad
		if validateRepositoryFixture(f) {
			t.Fatalf("unsafe path accepted: %q", bad)
		}
	}
	f := valid()
	f.Files[1].Filename = "FIRST.go"
	if validateRepositoryFixture(f) {
		t.Fatal("case-fold duplicate accepted")
	}
	f = valid()
	f.Files[0].Source = strings.Repeat("x", 65537)
	if validateRepositoryFixture(f) {
		t.Fatal("oversized fixture accepted")
	}
}
