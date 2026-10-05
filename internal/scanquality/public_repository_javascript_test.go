package scanquality

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

const (
	browserifyHMACRepoRoot       = "../../testdata/public_repositories/browserify-create-hmac-v1.1.7/repo"
	browserifyHMACSnapshotSHA256 = "dfddbc57a82787b1735653865312b4a884d912a2a32109397ec4accad6c96f61"
)

// The author-reviewed desired sites include implementation constructors and
// two test-only wrapper calls. Observed checkpoints preserve known defects.
func TestPinnedWholeBrowserifyHMACRepository(t *testing.T) {
	paths, snapshot := inspectPublicSnapshot(t, browserifyHMACRepoRoot)
	if len(paths) != 10 || snapshot != browserifyHMACSnapshotSHA256 {
		t.Fatalf("public JavaScript fixture identity changed: files=%d canonical_sha256=%s", len(paths), snapshot)
	}
	license, err := os.ReadFile(filepath.Join(browserifyHMACRepoRoot, "LICENSE"))
	if err != nil || !bytes.Contains(license, []byte("The MIT License (MIT)")) || !bytes.Contains(license, []byte("Copyright (c) 2017 crypto-browserify contributors")) {
		t.Fatal("pinned MIT license is missing or changed")
	}
	source, err := os.ReadFile(filepath.Join(browserifyHMACRepoRoot, "browser.js"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(source), "\n")
	if len(lines) < 61 || !strings.Contains(lines[55], "new Hmac(") || !strings.Contains(lines[58], "new Legacy(md5, key)") || !strings.Contains(lines[60], "new Hmac(alg, key)") {
		t.Fatal("authored HMAC constructor oracle no longer matches source intent")
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: browserifyHMACRepoRoot, Asset: model.Asset{ID: "browserify-create-hmac-v1.1.7", Name: "browserify-create-hmac-v1.1.7", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	wants := map[string][]Expected{
		"browser.js": {{RuleID: "hmac", Line: 56}, {RuleID: "hmac", Line: 59}, {RuleID: "hmac", Line: 61}},
		"test.js":    {{RuleID: "hmac", Line: 16}, {RuleID: "hmac", Line: 33}},
	}
	var expected, observed, truePositives, falsePositives, falseNegatives int
	var actualSites []string
	for _, finding := range r.Findings {
		if finding.RuleID != "hmac" || finding.Detector != "javascript-lexical-v4" && parserBuildMode == "non-cgo-fallback" {
			t.Fatal("unexpected algorithm or detector in public JavaScript fixture")
		}
		if finding.Confidence != "MEDIUM" {
			t.Fatal("bounded module inference overstates confidence")
		}
		if finding.Location.File == "browser.js" && finding.Location.Line == 59 {
			if finding.Parameters == nil || finding.Parameters.Digest != "MD5" || finding.Classical == nil || finding.Classical.Status != model.Red || finding.Classical.Operation != model.OperationMessageAuthentication {
				t.Fatal("MD5-backed HMAC lost operation or policy context")
			}
		}
		if finding.Location.File == "test.js" && finding.Parameters != nil && finding.Parameters.Digest != "" {
			t.Fatal("loop algorithm list became a specific consumer hash")
		}
		actualSites = append(actualSites, fmt.Sprintf("%s:%d", finding.Location.File, finding.Location.Line))
	}
	sort.Strings(actualSites)
	for _, file := range []string{"browser.js", "index.js", "legacy.js", "test.js"} {
		var findings []model.Finding
		for _, finding := range r.Findings {
			if finding.Location.File == file {
				findings = append(findings, finding)
			}
		}
		counts := score(Case{Filename: file, Expected: wants[file]}, findings).Counts
		expected += counts.Expected
		observed += counts.Observed
		truePositives += counts.TruePositives
		falsePositives += counts.FalsePositives
		falseNegatives += counts.FalseNegatives
	}
	if expected != 5 || observed != len(r.Findings) {
		t.Fatal("unscored public JavaScript findings or wrong desired denominator")
	}
	if parserBuildMode == "cgo-native" {
		if observed != 5 || truePositives != 5 || falsePositives != 0 || falseNegatives != 0 || !reflect.DeepEqual(actualSites, []string{"browser.js:56", "browser.js:59", "browser.js:61", "test.js:16", "test.js:33"}) {
			t.Fatalf("native public JavaScript checkpoint changed: observed=%d tp=%d fp=%d fn=%d sites=%v", observed, truePositives, falsePositives, falseNegatives, actualSites)
		}
	} else {
		wantSites := []string{"browser.js:56", "browser.js:59", "browser.js:61", "test.js:16", "test.js:33"}
		if observed != 5 || truePositives != 5 || falsePositives != 0 || falseNegatives != 0 || !reflect.DeepEqual(actualSites, wantSites) {
			t.Fatalf("fallback public JavaScript checkpoint changed: observed=%d tp=%d fp=%d fn=%d sites=%v", observed, truePositives, falsePositives, falseNegatives, actualSites)
		}
	}
	if r.Coverage.FilesDiscovered != 10 || r.Coverage.FilesScanned != 5 || r.Coverage.FilesSkipped != 4 || r.Coverage.FilesIgnored != 3 || r.Coverage.FilesUnsupported != 1 || r.Coverage.ManifestsDiscovered != 1 || r.Coverage.ManifestsAnalyzed != 1 || r.Coverage.Complete() || len(r.Errors) != 0 || r.Status != model.Gray {
		t.Fatalf("whole JavaScript repository coverage changed: discovered=%d scanned=%d skipped=%d ignored=%d unsupported=%d manifests=%d/%d errors=%d status=%s", r.Coverage.FilesDiscovered, r.Coverage.FilesScanned, r.Coverage.FilesSkipped, r.Coverage.FilesIgnored, r.Coverage.FilesUnsupported, r.Coverage.ManifestsDiscovered, r.Coverage.ManifestsAnalyzed, len(r.Errors), r.Status)
	}
}
