package report

import (
	"os"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestHTMLRendersGroupedLocations(t *testing.T) {
	path := t.TempDir() + "/report.html"
	report := model.Report{Findings: []model.Finding{{Location: model.Location{File: "Service.java", Line: 4}, Locations: []model.Location{{File: "Service.java", Line: 4}, {File: "Service.java", Line: 5}}}}}
	if err := HTML(path, report); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, location := range []string{"Service.java:4", "Service.java:5"} {
		if !strings.Contains(string(body), location) {
			t.Fatalf("HTML omitted grouped location %q", location)
		}
	}
}
