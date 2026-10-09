package scripts

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A scheduled fuzz run must have more than its summed fuzz-time flags. CI
// checkout, Go setup, package compilation and corpus startup consume time too.
func TestCIFuzzBudgetKeepsSetupHeadroom(t *testing.T) {
	body, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(body)
	start := strings.Index(workflow, "\n  fuzz:\n")
	if start < 0 {
		t.Fatal("weekly/manual fuzz job missing")
	}
	job := workflow[start:]
	if !strings.Contains(job, "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'") {
		t.Fatal("fuzz scheduling changed without review")
	}
	limit := regexp.MustCompile(`(?m)^    timeout-minutes: ([0-9]+)$`).FindStringSubmatch(job)
	if len(limit) != 2 {
		t.Fatal("fuzz job needs an explicit wall-clock limit")
	}
	minutes, err := strconv.Atoi(limit[1])
	if err != nil || minutes != 20 {
		t.Fatal("fuzz job wall-clock limit changed without review")
	}
	if strings.Contains(job, "continue-on-error:") || regexp.MustCompile(`(?m)^        if:`).MatchString(job) {
		t.Fatal("fuzz job cannot mask or conditionally skip a target")
	}
	// Pin every step, its package, order and duration. A skipped, masked or
	// removed command cannot be counted as a completed campaign.
	want := []struct {
		pkg, target string
		seconds     int
	}{
		{"./internal/detector", "FuzzPythonAnalyzer", 60},
		{"./internal/detector", "FuzzCStyleAnalyzers", 60},
		{"./internal/scanner/repository", "FuzzPrivateKeyBodyNeverReported", 60},
		{"./internal/scanner/certificate", "FuzzPublicPEMParser", 30},
		{"./internal/scanner/manifest", "FuzzManifestParsers", 30},
		{"./internal/report", "FuzzLocalSourceRolesJSON", 30},
		{"./internal/report", "FuzzReport17SourceContextJSON", 30},
		{"./internal/execution", "FuzzSignedResultJSON", 30},
		{"./internal/discovery", "FuzzParseRepositoryObservationEvent", 30},
		{"./internal/webbff", "FuzzDashboardReadResponse", 30},
		{"./internal/webbff", "FuzzDashboardAssetQuery", 30},
		{"./internal/dashboard", "FuzzBuildAlgorithmInventory", 30},
		{"./internal/classical", "FuzzTypedCryptographicParameterExtraction", 30},
		{"./internal/identityprovider/samlbroker", "FuzzInspectSAMLXML", 30},
		{"./internal/identityprovider/directory", "FuzzTrustBundleParsing", 30},
		{"./internal/identityprovider/directory", "FuzzActiveDirectoryBinaryIdentifiers", 30},
	}
	runs := regexp.MustCompile(`(?m)^      - run: (.+)$`).FindAllStringSubmatch(job, -1)
	if len(runs) != len(want) {
		t.Fatalf("fuzz step set changed: got %d; review campaign and budget", len(runs))
	}
	seconds := 0
	for i, target := range want {
		command := fmt.Sprintf("go test %s -run '^$' -fuzz %s -fuzztime %ds", target.pkg, target.target, target.seconds)
		if target.target == "FuzzSignedResultJSON" {
			command += " -parallel 2"
		}
		if runs[i][1] != command {
			t.Fatalf("fuzz step %d changed or masked: got %q", i+1, runs[i][1])
		}
		seconds += target.seconds
	}
	if seconds != 570 || minutes*60-seconds < 5*60 {
		t.Fatalf("fuzz campaign lacks setup headroom: limit=%dm targets=%ds", minutes, seconds)
	}
	makefile, err := os.ReadFile("../Makefile")
	if err != nil || !strings.Contains(string(makefile), "go test ./internal/execution -run '^$$' -fuzz FuzzSignedResultJSON -fuzztime 10s -parallel 2") {
		t.Fatal("local make fuzz must include the signed-result target")
	}
}
