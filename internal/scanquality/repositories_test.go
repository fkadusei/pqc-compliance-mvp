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
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/supportmatrix"
)

type repositoryFixture struct {
	ID                         string            `json:"id"`
	Rationale                  string            `json:"rationale"`
	NegativeApplication        bool              `json:"negative_application,omitempty"`
	Files                      []Case            `json:"files"`
	Observed                   repositoryCounts  `json:"observed"`
	ObservedFallback           *repositoryCounts `json:"observed_fallback,omitempty"`
	FalsePositiveFiles         map[string]int    `json:"false_positive_files,omitempty"`
	FalsePositiveFilesFallback map[string]int    `json:"false_positive_files_fallback,omitempty"`
	ObservedScope              *repositoryScope  `json:"observed_scope,omitempty"`
}

type repositoryScope struct {
	FilesDiscovered int `json:"files_discovered"`
	FilesScanned    int `json:"files_scanned"`
	FilesSkipped    int `json:"files_skipped"`
	FilesIgnored    int `json:"files_ignored"`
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

type negativeWaveRow struct {
	ID             string `json:"id"`
	Profile        string `json:"profile"`
	SourceFiles    int    `json:"source_files"`
	Findings       int    `json:"findings"`
	FalsePositives int    `json:"false_positives"`
	Coverage       string `json:"coverage"`
	Status         string `json:"overall_status"`
}

func validateRepositoryFixture(f repositoryFixture) bool {
	if f.ID == "" || f.Rationale == "" || len(f.Files) < 2 || len(f.Files) > 16 {
		return false
	}
	seen := map[string]bool{}
	total := 0
	negativeProfile := ""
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
		if f.NegativeApplication {
			if len(file.Expected) != 0 || len(file.Declarations) != 0 || file.Profile == "direct-manifests" {
				return false
			}
			if negativeProfile != "" && negativeProfile != file.Profile {
				return false
			}
			negativeProfile = file.Profile
		}
		if validateCorpus(Corpus{SchemaVersion: "1.0.0", Version: "1.3.3", Provenance: "original", ReviewStatus: "author-reviewed", Scope: "multi-file", Cases: []Case{file}}) != nil {
			return false
		}
	}
	validFalsePositiveFiles := func(counts repositoryCounts, byFile map[string]int) bool {
		count := 0
		for path, n := range byFile {
			if !seen[strings.ToLower(path)] || n < 1 || n > counts.FalsePositives {
				return false
			}
			count += n
		}
		return count == counts.FalsePositives
	}
	if !validFalsePositiveFiles(f.Observed, f.FalsePositiveFiles) {
		return false
	}
	if f.ObservedFallback == nil {
		return len(f.FalsePositiveFilesFallback) == 0
	}
	if !validFalsePositiveFiles(*f.ObservedFallback, f.FalsePositiveFilesFallback) {
		return false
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
	if d.Decode(new(any)) != io.EOF || len(fixtures) != 15 {
		t.Fatal("invalid repository fixture catalog")
	}
	seenIDs := map[string]bool{}
	negativeProfiles := map[string]bool{}
	negativeRows := []negativeWaveRow{}
	for _, fixture := range fixtures {
		if seenIDs[fixture.ID] {
			t.Fatalf("duplicate repository fixture ID: %s", fixture.ID)
		}
		if !validateRepositoryFixture(fixture) {
			t.Fatalf("unsafe or invalid repository fixture: %s", fixture.ID)
		}
		seenIDs[fixture.ID] = true
		if fixture.NegativeApplication {
			profile := fixture.Files[0].Profile
			if negativeProfiles[profile] {
				t.Fatalf("duplicate negative application profile: %s", profile)
			}
			negativeProfiles[profile] = true
		}
		t.Run(fixture.ID, func(t *testing.T) {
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
			if fixture.NegativeApplication && (r.Status == model.Green || !r.Coverage.Complete() || r.Coverage.FilesScanned != len(fixture.Files) || r.Coverage.FilesSkipped != 0 || r.Coverage.FilesIgnored != 0) {
				t.Fatalf("no-crypto application gained GREEN or lost source coverage: status=%s coverage=%+v", r.Status, r.Coverage)
			}
			if fixture.ObservedScope != nil {
				actual := repositoryScope{r.Coverage.FilesDiscovered, r.Coverage.FilesScanned, r.Coverage.FilesSkipped, r.Coverage.FilesIgnored}
				if actual != *fixture.ObservedScope {
					t.Fatalf("repository scope checkpoint changed: got %+v want %+v", actual, *fixture.ObservedScope)
				}
			}
			var total repositoryCounts
			falsePositiveFiles := map[string]int{}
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
				if s.FalsePositives > 0 {
					falsePositiveFiles[file.Filename] = s.FalsePositives
				}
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
			want := fixture.Observed
			if parserBuildMode == "non-cgo-fallback" && fixture.ObservedFallback != nil {
				want = *fixture.ObservedFallback
			}
			if !reflect.DeepEqual(total, want) {
				for _, finding := range r.Findings {
					t.Logf("observed fixture site: %s %s:%d", finding.RuleID, finding.Location.File, finding.Location.Line)
				}
				t.Fatalf("observed checkpoint changed in %s: got %+v want %+v; review source oracle, never hide a scanner defect", parserBuildMode, total, want)
			}
			wantFalsePositiveFiles := fixture.FalsePositiveFiles
			if parserBuildMode == "non-cgo-fallback" && fixture.FalsePositiveFilesFallback != nil {
				wantFalsePositiveFiles = fixture.FalsePositiveFilesFallback
			}
			if len(wantFalsePositiveFiles) == 0 {
				wantFalsePositiveFiles = map[string]int{}
			}
			if !reflect.DeepEqual(falsePositiveFiles, wantFalsePositiveFiles) {
				t.Fatalf("false-positive file checkpoint changed in %s: got %+v want %+v", parserBuildMode, falsePositiveFiles, wantFalsePositiveFiles)
			}
			if fixture.NegativeApplication {
				negativeRows = append(negativeRows, negativeWaveRow{ID: fixture.ID, Profile: fixture.Files[0].Profile,
					SourceFiles: len(fixture.Files), Findings: total.Findings, FalsePositives: total.FalsePositives,
					Coverage: "complete", Status: string(r.Status)})
			}
			t.Logf("mode=%s findings=%d expected-matches=%d false-positives=%d parameter-checks=%d parameter-correct=%d declarations=%d declarations-correct=%d; author-reviewed synthetic repository only", parserBuildMode, total.Findings, total.TruePositives, total.FalsePositives, total.ParameterChecks, total.ParameterCorrect, total.Declarations, total.DeclarationsCorrect)
		})
	}
	for _, profile := range []string{"python-cryptography", "go-stdlib", "java-jca", "javascript-node", "typescript-node", "c-openssl", "cpp-openssl", "csharp-dotnet"} {
		if !negativeProfiles[profile] {
			t.Errorf("no-crypto application missing language profile: %s", profile)
		}
	}
	if len(negativeProfiles) != 8 {
		t.Fatalf("no-crypto application wave incomplete: %d language profiles", len(negativeProfiles))
	}
	if t.Failed() {
		return // A failed run must not emit a reviewable summary.
	}
	if parent := os.Getenv("PQCSCAN_NEGATIVE_WAVE_OUTPUT"); parent != "" {
		db, err := cryptodb.Load()
		if err != nil {
			t.Fatal("negative-wave ruleset unavailable")
		}
		matrix, err := supportmatrix.Current()
		if err != nil {
			t.Fatal("negative-wave matrix unavailable")
		}
		if report.EnsureDir(parent) != nil {
			t.Fatal("negative-wave output unavailable")
		}
		dir, err := os.MkdirTemp(parent, parserBuildMode+"-")
		if err != nil {
			t.Fatal("negative-wave output unavailable")
		}
		body, err := json.MarshalIndent(struct {
			SchemaVersion  string            `json:"schema_version"`
			SourceVersion  string            `json:"source_version"`
			RulesetVersion string            `json:"ruleset_version"`
			MatrixVersion  string            `json:"matrix_version"`
			Mode           string            `json:"parser_build_mode"`
			GOOS           string            `json:"goos"`
			GOARCH         string            `json:"goarch"`
			Meaning        string            `json:"meaning"`
			Approval       string            `json:"review_status"`
			Rows           []negativeWaveRow `json:"applications"`
		}{"1.0.0", app.Version, db.Version, matrix.MatrixVersion, parserBuildMode, runtime.GOOS, runtime.GOARCH,
			"Eight authored two-file no-crypto applications; counts are not ecosystem rates or positive coverage.",
			"author-reviewed; independent review pending", negativeRows}, "", "  ")
		if err != nil {
			t.Fatal("negative-wave summary unavailable")
		}
		file, err := os.OpenFile(filepath.Join(dir, "summary.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("negative-wave summary unavailable")
		}
		_, err = file.Write(append(body, '\n'))
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			t.Fatal("negative-wave summary write failed")
		}
		t.Logf("Negative-wave summary: %s/summary.json", dir)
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
	f = valid()
	f.Observed.FalsePositives = 1
	f.FalsePositiveFiles = map[string]int{"../outside.go": 1}
	if validateRepositoryFixture(f) {
		t.Fatal("false-positive checkpoint outside fixture accepted")
	}
	f.FalsePositiveFiles = map[string]int{"first.go": 2}
	if validateRepositoryFixture(f) {
		t.Fatal("false-positive checkpoint count mismatch accepted")
	}
	f = valid()
	f.NegativeApplication = true
	if !validateRepositoryFixture(f) {
		t.Fatal("valid negative application rejected")
	}
	f.Files[0].Expected = []Expected{{RuleID: "rsa", Line: 1}}
	if validateRepositoryFixture(f) {
		t.Fatal("negative application with a positive oracle accepted")
	}
	f = valid()
	f.NegativeApplication = true
	f.Files[1].Profile = "python-cryptography"
	if validateRepositoryFixture(f) {
		t.Fatal("mixed-profile negative application accepted")
	}
}

func TestMalformedJavaAndCSharpCannotProduceCompleteOrGreenEvidence(t *testing.T) {
	for _, tc := range []struct{ name, source string }{
		{"Broken.java", `class Broken { String note = "KeyPairGenerator.getInstance(\"RSA\") PQC-CANARY`},
		{"Broken.cs", `class Broken { string note = "RSA.Create() PQC-CANARY`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, tc.name), []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			e, err := engine.NewDefault("quality-test")
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: tc.name, Name: tc.name, Type: "repository"}})
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Findings) != 0 || r.Coverage.FilesFailed != 1 || r.Coverage.Complete() || r.Status == model.Green || r.Assessment == nil || r.Assessment.Status == model.Green || len(r.Errors) != 1 {
				t.Fatalf("malformed source escaped incomplete coverage: findings=%d failed=%d complete=%v status=%s errors=%d", len(r.Findings), r.Coverage.FilesFailed, r.Coverage.Complete(), r.Status, len(r.Errors))
			}
			if strings.Contains(r.Errors[0].Message, "PQC-CANARY") {
				t.Fatal("target source leaked in classified parser error")
			}
		})
	}
}

func TestLocalLookalikeTypesAloneCannotEstablishReadiness(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"Unrelated.java": "class KeyPairGenerator { static Object getInstance(String value) { return value; } }\n" +
			"class Unrelated { Object fake() { return KeyPairGenerator.getInstance(\"RSA\"); } }\n",
		"Unrelated.cs": "class RSA { public static object Create() { return new object(); } }\n" +
			"class Unrelated { object Fake() { return RSA.Create(); } }\n",
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "lookalikes", Name: "lookalikes", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 || r.Status == model.Green || r.Assessment == nil || r.Assessment.Status == model.Green {
		t.Fatalf("local lookalikes became evidence or readiness: findings=%d status=%s", len(r.Findings), r.Status)
	}
}
