package scripts

import (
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
	if err != nil || minutes < 1 {
		t.Fatal("invalid fuzz job wall-clock limit")
	}
	targets := regexp.MustCompile(`-fuzz (Fuzz[A-Za-z0-9]+) -fuzztime ([0-9]+)s`).FindAllStringSubmatch(job, -1)
	if len(targets) != 15 {
		t.Fatalf("fuzz target set changed: got %d; review campaign and budget", len(targets))
	}
	seen := make(map[string]bool, len(targets))
	seconds := 0
	for _, target := range targets {
		if seen[target[1]] {
			t.Fatalf("duplicate CI fuzz target: %s", target[1])
		}
		seen[target[1]] = true
		duration, err := strconv.Atoi(target[2])
		if err != nil || duration < 1 {
			t.Fatal("invalid fuzz target duration")
		}
		seconds += duration
	}
	if !seen["FuzzLocalSourceRolesJSON"] || !seen["FuzzReport17SourceContextJSON"] || minutes*60-seconds < 5*60 {
		t.Fatalf("fuzz campaign lacks source-role coverage or five minutes of setup headroom: limit=%dm targets=%ds", minutes, seconds)
	}
}
