package scanquality

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
	"github.com/example/pqcscan/internal/supportmatrix"
)

const markupsafeHoldoutRoot = "../../testdata/public_holdouts/markupsafe"

type markupsafeFile struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type markupsafeVersion struct {
	ID             string           `json:"id"`
	Tag            string           `json:"tag"`
	Repository     string           `json:"repository"`
	Commit         string           `json:"commit"`
	License        string           `json:"license"`
	Scope          string           `json:"scope"`
	Lane           string           `json:"lane"`
	Files          []markupsafeFile `json:"files"`
	Bytes          int              `json:"bytes"`
	SnapshotSHA256 string           `json:"snapshot_sha256"`
}

type markupsafeCatalog struct {
	SchemaVersion string              `json:"schema_version"`
	Purpose       string              `json:"purpose"`
	ReviewStatus  string              `json:"review_status"`
	Versions      []markupsafeVersion `json:"versions"`
}

type markupsafeAnchor struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type markupsafeDesiredVersion struct {
	ID                        string             `json:"id"`
	Tag                       string             `json:"tag"`
	Commit                    string             `json:"commit"`
	SnapshotSHA256            string             `json:"snapshot_sha256"`
	ExpectedFileCount         int                `json:"expected_file_count"`
	ExpectedDirectCryptoSites []Expected         `json:"expected_direct_crypto_sites"`
	SourceAnchors             []markupsafeAnchor `json:"source_anchors"`
	Rationale                 string             `json:"rationale"`
}

type markupsafeDesired struct {
	SchemaVersion string                     `json:"schema_version"`
	ReviewStatus  string                     `json:"review_status"`
	Purpose       string                     `json:"purpose"`
	Versions      []markupsafeDesiredVersion `json:"versions"`
}

type markupsafeObservation struct {
	ID       string              `json:"id"`
	Mode     string              `json:"parser_build_mode"`
	Findings []markupsafeFinding `json:"findings"`
	Coverage model.Coverage      `json:"coverage"`
	Errors   int                 `json:"collection_errors"`
	Status   model.Status        `json:"overall_status"`
}

type markupsafeFinding struct {
	RuleID   string `json:"rule_id"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Detector string `json:"detector"`
}

type markupsafeObserved struct {
	SchemaVersion string                  `json:"schema_version"`
	Meaning       string                  `json:"meaning"`
	Rows          []markupsafeObservation `json:"rows"`
}

func strictMarkupSafeJSON(t *testing.T, path string, out any) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64*1024 {
		t.Fatal("public holdout metadata type or size invalid")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("public holdout metadata unavailable")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		t.Fatal("public holdout metadata invalid")
	}
}

var markupsafePrivateMarker = regexp.MustCompile(`(?i)-----BEGIN [^-\r\n]*PRIVATE KEY-----`)

func readMarkupSafeFile(t *testing.T, path string, limit int) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal("public holdout file unavailable")
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 64*1024)
	var body []byte
	for {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) || len(body)+len(line) > limit || bytes.IndexByte(line, 0) >= 0 ||
			markupsafePrivateMarker.Match(append(append([]byte(nil), body[max(0, len(body)-128):]...), line...)) {
			t.Fatal("public holdout source failed marker or size admission")
		}
		body = append(body, line...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal("public holdout source read failed")
		}
	}
	if !utf8.Valid(body) {
		t.Fatal("public holdout source is not UTF-8 text")
	}
	return body
}

func inspectMarkupSafeVersion(t *testing.T, spec markupsafeVersion) map[string][]byte {
	t.Helper()
	root := filepath.Join(markupsafeHoldoutRoot, spec.ID, "repo")
	if spec.Repository != "pallets/markupsafe" || spec.Scope != "complete tracked public tree; not installed/runtime application" ||
		spec.Lane != "untuned-holdout" || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(spec.Commit) ||
		!regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(spec.SnapshotSHA256) || len(spec.Files) < 2 || len(spec.Files) > 64 || spec.Bytes > 1024*1024 {
		t.Fatal("public holdout scope invalid")
	}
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
		t.Fatal("public holdout path admission failed")
	}
	sort.Strings(actual)
	if len(actual) != len(spec.Files) {
		t.Fatal("public holdout file inventory changed")
	}
	files, digest, total := map[string][]byte{}, sha256.New(), 0
	for i, f := range spec.Files {
		if f.Path != actual[i] || !fs.ValidPath(f.Path) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(f.SHA256) ||
			f.Bytes < 0 || f.Bytes > 512*1024 || f.Mode != "100644" && f.Mode != "100755" {
			t.Fatal("public holdout catalog path or mode changed")
		}
		path := filepath.Join(root, filepath.FromSlash(f.Path))
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != int64(f.Bytes) || (info.Mode()&0111 != 0) != (f.Mode == "100755") {
			t.Fatal("public holdout file type or size changed")
		}
		body := readMarkupSafeFile(t, path, 512*1024)
		sum := sha256.Sum256(body) // Test-only fixture identity, not product posture.
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			t.Fatal("public holdout file bytes changed")
		}
		total += len(body)
		if total > 1024*1024 {
			t.Fatal("public holdout total budget exceeded")
		}
		files[f.Path] = body
		digest.Write([]byte(f.Path))
		digest.Write([]byte{0})
		digest.Write(body)
		digest.Write([]byte{0})
	}
	if total != spec.Bytes || hex.EncodeToString(digest.Sum(nil)) != spec.SnapshotSHA256 || len(files[spec.License]) < 100 {
		t.Fatal("public holdout snapshot or license identity changed")
	}
	return files
}

func TestPinnedMarkupSafeVersionHoldouts(t *testing.T) {
	var catalog markupsafeCatalog
	strictMarkupSafeJSON(t, filepath.Join(markupsafeHoldoutRoot, "catalog.json"), &catalog)
	var desired markupsafeDesired
	strictMarkupSafeJSON(t, "testdata/markupsafe_holdout_desired.json", &desired)
	if catalog.SchemaVersion != "1.0.0" || catalog.Purpose != "frozen public whole-tree holdout; no answer key" ||
		catalog.ReviewStatus != "author-prepared; non-author review pending" || len(catalog.Versions) != 2 ||
		desired.SchemaVersion != "1.0.0" || desired.ReviewStatus != "author-drafted before measurement; independent review pending" || len(desired.Versions) != 2 {
		t.Fatal("public holdout review authority or schema changed")
	}
	ids := []string{"markupsafe-2.1.5", "markupsafe-3.0.4"}
	for i, spec := range catalog.Versions {
		want := desired.Versions[i]
		if spec.ID != ids[i] || want.ID != spec.ID || want.Tag != spec.Tag || want.Commit != spec.Commit || want.SnapshotSHA256 != spec.SnapshotSHA256 ||
			want.ExpectedFileCount != len(spec.Files) || want.ExpectedDirectCryptoSites == nil || len(want.ExpectedDirectCryptoSites) != 0 || len(want.SourceAnchors) != 2 || want.Rationale == "" {
			t.Fatal("public holdout desired oracle or version identity changed")
		}
		snapshot := inspectMarkupSafeVersion(t, spec)
		for _, anchor := range want.SourceAnchors {
			lines := strings.Split(string(snapshot[anchor.File]), "\n")
			if anchor.Line < 1 || anchor.Line > len(lines) || !strings.Contains(lines[anchor.Line-1], anchor.Text) {
				t.Fatal("public holdout source-first anchor drift")
			}
		}
	}
	// Source identities and desired-empty direct API sites are validated before
	// the scan. The observed checkpoint is separate and cannot change the oracle.
	var observed markupsafeObserved
	strictMarkupSafeJSON(t, "testdata/markupsafe_holdout_observed.json", &observed)
	if observed.SchemaVersion != "1.0.0" || observed.Meaning != "scanner observations only; not independent correctness or ecosystem accuracy" || len(observed.Rows) != 4 {
		t.Fatal("public holdout observation checkpoint invalid")
	}

	e, err := engine.NewDefault(app.Version)
	if err != nil {
		t.Fatal(err)
	}
	rows := []markupsafeObservation{}
	output := ""
	if parent := os.Getenv("PQCSCAN_MARKUPSAFE_OUTPUT"); parent != "" {
		if report.EnsureDir(parent) != nil {
			t.Fatal("public holdout report directory unavailable")
		}
		output, err = os.MkdirTemp(parent, parserBuildMode+"-")
		if err != nil {
			t.Fatal("public holdout report directory unavailable")
		}
	}
	for _, spec := range catalog.Versions {
		t.Run(spec.ID, func(t *testing.T) {
			root := filepath.Join(markupsafeHoldoutRoot, spec.ID, "repo")
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			r, err := e.ScanRepository(ctx, engine.RepositoryRequest{Target: root,
				Asset: model.Asset{ID: spec.ID, Name: spec.ID + " public holdout", Type: "repository"}})
			if err != nil || r.Status == model.Green {
				t.Fatalf("holdout scan failed or became GREEN: err=%v status=%s", err, r.Status)
			}
			r2, err := e.ScanRepository(ctx, engine.RepositoryRequest{Target: root,
				Asset: model.Asset{ID: spec.ID, Name: spec.ID + " public holdout", Type: "repository"}})
			if err != nil || !reflect.DeepEqual(r.Findings, r2.Findings) || !reflect.DeepEqual(r.Coverage, r2.Coverage) || r.Status != r2.Status {
				t.Fatal("public holdout scanner observations are not repeatable")
			}
			row := markupsafeObservation{ID: spec.ID, Mode: parserBuildMode, Findings: []markupsafeFinding{},
				Coverage: r.Coverage, Errors: len(r.Errors), Status: r.Status}
			for _, f := range r.Findings {
				row.Findings = append(row.Findings, markupsafeFinding{RuleID: f.RuleID, File: f.Location.File, Line: f.Location.Line, Detector: f.Detector})
			}
			rows = append(rows, row)
			t.Logf("mode=%s id=%s files=%d/%d skipped=%d ignored=%d unsupported=%d manifests=%d/%d findings=%d errors=%d status=%s", parserBuildMode,
				spec.ID, r.Coverage.FilesScanned, r.Coverage.FilesDiscovered, r.Coverage.FilesSkipped, r.Coverage.FilesIgnored,
				r.Coverage.FilesUnsupported, r.Coverage.ManifestsAnalyzed, r.Coverage.ManifestsDiscovered, len(r.Findings), len(r.Errors), r.Status)
			for _, f := range r.Findings {
				t.Logf("observed site: rule=%s file=%s line=%d", f.RuleID, f.Location.File, f.Location.Line)
			}
			if output != "" {
				dir := filepath.Join(output, spec.ID)
				if report.EnsureDir(dir) != nil || report.JSON(filepath.Join(dir, "report.json"), r) != nil || report.HTML(filepath.Join(dir, "report.html"), r) != nil {
					t.Fatal("public holdout report output failed")
				}
			}
		})
	}
	if t.Failed() || len(rows) != 2 {
		t.Fatal("public holdout version measurement incomplete")
	}
	matched := 0
	for _, want := range observed.Rows {
		if want.Mode != parserBuildMode {
			continue
		}
		if matched >= len(rows) || !reflect.DeepEqual(rows[matched], want) {
			t.Fatalf("public holdout observation changed in %s: got %+v want %+v; do not rewrite the desired oracle", parserBuildMode, rows[matched], want)
		}
		matched++
	}
	if matched != 2 {
		t.Fatal("public holdout observation mode omitted")
	}
	if output != "" {
		db, err := cryptodb.Load()
		if err != nil {
			t.Fatal("public holdout ruleset unavailable")
		}
		matrix, err := supportmatrix.Current()
		if err != nil {
			t.Fatal("public holdout matrix unavailable")
		}
		body, err := json.MarshalIndent(struct {
			SchemaVersion  string                  `json:"schema_version"`
			SourceVersion  string                  `json:"source_version"`
			RulesetVersion string                  `json:"ruleset_version"`
			MatrixVersion  string                  `json:"matrix_version"`
			GOOS           string                  `json:"goos"`
			GOARCH         string                  `json:"goarch"`
			Meaning        string                  `json:"meaning"`
			ReviewStatus   string                  `json:"review_status"`
			Rows           []markupsafeObservation `json:"rows"`
		}{"1.0.0", app.Version, db.Version, matrix.MatrixVersion, runtime.GOOS, runtime.GOARCH,
			"scanner observations only; not independent correctness or ecosystem accuracy", catalog.ReviewStatus, rows}, "", "  ")
		if err != nil {
			t.Fatal("public holdout summary unavailable")
		}
		file, err := os.OpenFile(filepath.Join(output, "summary.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("public holdout summary unavailable")
		}
		_, err = file.Write(append(body, '\n'))
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			t.Fatal("public holdout summary write failed")
		}
		t.Logf("Public holdout summary: %s/summary.json", output)
	}
}
