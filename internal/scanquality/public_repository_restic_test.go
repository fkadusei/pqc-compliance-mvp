package scanquality

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

const (
	resticSnapshotRoot = "../../testdata/public_repositories/restic-v0.19.0-source"
	resticSnapshotHash = "9ef7da09962abf6a0753406df3a2d4018d5bbbda6daedf4db654f47f38d7d298"
	resticCommit       = "12875cc48ed34111f71fe94a24a47ad11660f3a4"
)

type resticSourceFile struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type resticSourceCatalog struct {
	SchemaVersion  string             `json:"schema_version"`
	Repository     string             `json:"repository"`
	Tag            string             `json:"tag"`
	Commit         string             `json:"commit"`
	Scope          string             `json:"scope"`
	License        string             `json:"license"`
	ReviewStatus   string             `json:"review_status"`
	Files          []resticSourceFile `json:"files"`
	Bytes          int                `json:"bytes"`
	SnapshotSHA256 string             `json:"snapshot_sha256"`
}

type resticAnchor struct {
	File      string `json:"file"`
	Line      int    `json:"line"`
	Role      string `json:"role"`
	Operation string `json:"operation"`
	Token     string `json:"token"`
}

type resticNegative struct {
	File  string `json:"file"`
	Line  int    `json:"line"`
	Token string `json:"token"`
}

type resticDesired struct {
	SchemaVersion    string           `json:"schema_version"`
	Repository       string           `json:"repository"`
	Commit           string           `json:"commit"`
	SnapshotSHA256   string           `json:"snapshot_sha256"`
	Scope            string           `json:"scope"`
	Sites            []resticAnchor   `json:"sites"`
	NegativeControls []resticNegative `json:"negative_controls"`
	Workflows        []string         `json:"reviewed_workflows_with_no_direct_in_tree_crypto"`
}

type resticFinding struct {
	RuleID   string `json:"rule_id"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Detector string `json:"detector"`
}

type resticObserved struct {
	SchemaVersion    string          `json:"schema_version"`
	Meaning          string          `json:"meaning"`
	SnapshotSHA256   string          `json:"snapshot_sha256"`
	SourceVersion    string          `json:"source_version"`
	RuleVersion      string          `json:"rule_version"`
	ParserBuildModes []string        `json:"parser_build_modes"`
	ReadinessStatus  model.Status    `json:"readiness_status"`
	AssessmentStatus model.Status    `json:"assessment_status"`
	ClassicalStatus  model.Status    `json:"classical_status"`
	StandardsStatus  model.Status    `json:"standards_status"`
	CBOMCount        int             `json:"cbom_count"`
	Coverage         model.Coverage  `json:"coverage"`
	Findings         []resticFinding `json:"findings"`
}

func strictResticJSON(t *testing.T, path string, out any) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil || len(body) > 128*1024 {
		t.Fatal("public application checkpoint unavailable or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		t.Fatal("public application checkpoint has invalid schema")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		t.Fatal("public application checkpoint has trailing JSON")
	}
}

func inspectResticSource(t *testing.T) (map[string][]byte, resticSourceCatalog) {
	t.Helper()
	var catalog resticSourceCatalog
	strictResticJSON(t, filepath.Join(resticSnapshotRoot, "catalog.json"), &catalog)
	if catalog.SchemaVersion != "1.0.0" || catalog.Repository != "restic/restic" || catalog.Tag != "v0.19.0" ||
		catalog.Commit != resticCommit || catalog.Scope != "reviewed 544-file sparse source selection; not whole upstream tree or runtime build" ||
		catalog.License != "LICENSE" || catalog.ReviewStatus != "independent Stage 1, Stage 2 and scope addendum retained outside Git" ||
		catalog.SnapshotSHA256 != resticSnapshotHash || len(catalog.Files) != 544 || catalog.Bytes > 8*1024*1024 {
		t.Fatal("public application catalog identity or bounds changed")
	}
	root := filepath.Join(resticSnapshotRoot, "repo")
	var actual []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fs.ErrInvalid
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || !fs.ValidPath(filepath.ToSlash(rel)) {
			return fs.ErrInvalid
		}
		actual = append(actual, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal("public application file inventory is unsafe")
	}
	sort.Strings(actual)
	if len(actual) != len(catalog.Files) {
		t.Fatal("public application file count changed")
	}
	files, digest, total, goCount := map[string][]byte{}, sha256.New(), 0, 0
	for i, entry := range catalog.Files {
		if entry.Path != actual[i] || (i > 0 && entry.Path <= catalog.Files[i-1].Path) ||
			entry.Mode != "100644" && entry.Mode != "100755" || entry.Bytes < 0 || entry.Bytes > 512*1024 ||
			len(entry.SHA256) != 64 {
			t.Fatal("public application catalog path or mode changed")
		}
		path := filepath.Join(root, filepath.FromSlash(entry.Path))
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != int64(entry.Bytes) ||
			(info.Mode()&0111 != 0) != (entry.Mode == "100755") {
			t.Fatal("public application file type, mode or size changed")
		}
		// Reuse the test-only marker-first, bounded UTF-8 reader. No key body is printed.
		body := readMarkupSafeFile(t, path, 512*1024)
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != entry.SHA256 {
			t.Fatal("public application file bytes changed")
		}
		if strings.HasSuffix(entry.Path, ".go") {
			goCount++
		}
		total += len(body)
		if total > 8*1024*1024 {
			t.Fatal("public application aggregate budget exceeded")
		}
		files[entry.Path] = body
		digest.Write([]byte(entry.Path))
		digest.Write([]byte{0})
		digest.Write(body)
		digest.Write([]byte{0})
	}
	if goCount != 536 || total != catalog.Bytes || fmt.Sprintf("%x", digest.Sum(nil)) != resticSnapshotHash ||
		!bytes.Contains(files["LICENSE"], []byte("BSD 2-Clause License")) ||
		!bytes.Contains(files["LICENSE"], []byte("Copyright (c) 2014, Alexander Neumann")) {
		t.Fatal("public application snapshot or original license changed")
	}
	return files, catalog
}

func TestPinnedResticApplicationSourceObservations(t *testing.T) {
	files, catalog := inspectResticSource(t)
	var desired resticDesired
	strictResticJSON(t, "testdata/restic_source_desired.json", &desired)
	var observed resticObserved
	strictResticJSON(t, "testdata/restic_source_observed.json", &observed)
	if desired.SchemaVersion != "1.0.0" || desired.Repository != catalog.Repository || desired.Commit != catalog.Commit ||
		desired.SnapshotSHA256 != catalog.SnapshotSHA256 || desired.Scope != "selected reviewer-adjudicated source anchors; not complete worksheet or Go accuracy oracle" ||
		len(desired.Sites) != 11 || len(desired.NegativeControls) != 2 ||
		!reflect.DeepEqual(desired.Workflows, []string{".github/workflows/codespell.yml", ".github/workflows/docker.yml", ".github/workflows/tests.yml"}) ||
		observed.SchemaVersion != "1.0.0" || observed.Meaning != "frozen native and non-cgo scanner observations, not a desired answer key" ||
		observed.SnapshotSHA256 != catalog.SnapshotSHA256 || observed.SourceVersion != "0.100.0" || observed.RuleVersion != "1.23.0" ||
		!reflect.DeepEqual(observed.ParserBuildModes, []string{"native", "non-cgo"}) || len(observed.Findings) != 36 {
		t.Fatal("public application source oracle or observed checkpoint changed")
	}
	for _, anchor := range desired.Sites {
		lines := strings.Split(string(files[anchor.File]), "\n")
		if anchor.Line < 1 || anchor.Line > len(lines) || anchor.Role == "" || anchor.Operation == "" ||
			anchor.Token == "" || !strings.Contains(lines[anchor.Line-1], anchor.Token) {
			t.Fatal("reviewed public application source anchor changed")
		}
	}
	for _, negative := range desired.NegativeControls {
		lines := strings.Split(string(files[negative.File]), "\n")
		if negative.Line < 1 || negative.Line > len(lines) || !strings.Contains(lines[negative.Line-1], negative.Token) {
			t.Fatal("reviewed public application negative control changed")
		}
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(resticSnapshotRoot, "repo")
	ledger := loadResticGapLedger(t)
	expectedNew := make(map[string]resticGapSite)
	for _, site := range ledger.Sites {
		expectedNew[fmt.Sprintf("%s:%d:%s", site.File, site.Line, site.RuleID)] = site
	}
	for pass := 0; pass < 2; pass++ {
		r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root,
			Asset: model.Asset{ID: "restic-v0.19.0-source", Name: "restic v0.19.0 public source specimen", Type: "repository"}})
		if err != nil {
			t.Fatal(err)
		}
		if r.SchemaVersion != "1.5.0" || r.ToolVersion != "quality-test" || r.Status != observed.ReadinessStatus ||
			r.Assessment == nil || r.Assessment.Status != observed.AssessmentStatus || r.Classical == nil || r.Classical.Status != observed.ClassicalStatus ||
			r.Standards == nil || r.Standards.Status != observed.StandardsStatus || len(r.CBOM) < observed.CBOMCount ||
			!reflect.DeepEqual(r.Coverage, observed.Coverage) || len(r.Errors) != 0 {
			t.Fatalf("public application coverage, version or posture changed: schema=%s tool=%s status=%s assessment=%v classical=%v standards=%v cbom=%d coverage=%+v errors=%d",
				r.SchemaVersion, r.ToolVersion, r.Status, r.Assessment, r.Classical, r.Standards, len(r.CBOM), r.Coverage, len(r.Errors))
		}
		got := make([]resticFinding, 0, len(r.Findings))
		matched := make(map[string]bool)
		for _, finding := range r.Findings {
			if finding.RuleVersion != "1.24.0" || strings.Contains(finding.Evidence, "PRIVATE KEY") {
				t.Fatal("public application rule identity or evidence safety changed")
			}
			key := fmt.Sprintf("%s:%d:%s", finding.Location.File, finding.Location.Line, finding.RuleID)
			if site, ok := expectedNew[key]; ok {
				if matched[key] || finding.Detector != "go-ast-v7" || finding.Classical == nil || finding.Classical.Status != model.Gray || finding.Status != model.Gray || finding.QuantumRisk ||
					finding.Parameters == nil || string(finding.Parameters.Operation) != site.Operation || finding.Parameters.OperationConfidence != site.Confidence || len(finding.SemanticFacts) != 1 ||
					!strings.HasPrefix(finding.SemanticFacts[0], site.Method+"(<opaque>)") || finding.Parameters.KeySizeBits != 0 || finding.Parameters.EstimatedSecurityStrengthBits != 0 {
					t.Fatal("new source site duplicate/incorrect/overclaimed")
				}
				matched[key] = true
				continue
			}
			got = append(got, resticFinding{finding.RuleID, finding.Location.File, finding.Location.Line, finding.Detector})
		}
		if len(matched) != ledger.ExpectedNewSites || len(r.Findings) != 59 || r.Classical.Summary[model.Red] != 7 {
			t.Fatal("fixed gaps incomplete or baseline RED changed")
		}
		if !reflect.DeepEqual(got, observed.Findings) {
			t.Fatal("public application scanner observations changed")
		}
		for _, workflow := range desired.Workflows {
			for _, finding := range got {
				if finding.File == workflow {
					t.Fatal("reviewed workflow gained a direct crypto finding")
				}
			}
		}
		if pass == 0 {
			dir := t.TempDir()
			jsonPath, htmlPath := filepath.Join(dir, "report.json"), filepath.Join(dir, "report.html")
			if err := report.JSON(jsonPath, r); err != nil {
				t.Fatal(err)
			}
			if err := report.HTML(htmlPath, r); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{jsonPath, htmlPath} {
				body, err := os.ReadFile(path)
				if err != nil || bytes.Contains(body, []byte("-----BEGIN")) || bytes.Contains(body, []byte("PRIVATE KEY")) {
					t.Fatal("public application report has unsafe material")
				}
			}
		}
	}
}
