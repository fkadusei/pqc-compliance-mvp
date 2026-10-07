package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/sourcecontext"
)

// FuzzReport17SourceContextJSON exercises the receive-first document parser.
// It does not authorize a hosted result or adjudicate production actions.
func FuzzReport17SourceContextJSON(f *testing.F) {
	base, err := json.Marshal(sourceContextReportFixture(f))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(base)
	f.Add(bytes.Replace(base, []byte(`"go_test_source_count":1`), []byte(`"go_test_source_count":0,"go_test_source_count":1`), 1))
	f.Add(bytes.Replace(base, []byte(`"build_selection":"UNVERIFIED"`), []byte(`"build_selection":"PRODUCTION"`), 1))
	f.Add([]byte("\xff"))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 512*1024 {
			return // The explicit maximum-body test covers the 16-MiB boundary.
		}
		if ValidateJSON(body) != nil {
			return
		}
		var r model.Report
		if json.Unmarshal(body, &r) != nil {
			t.Fatal("validated report could not be typed")
		}
		if r.SchemaVersion != "1.7.0" {
			return // Existing historical versions have separate compatibility tests.
		}
		if strictUniqueJSON(body, 16<<20, 64, 200000) != nil || sourcecontext.ValidateCandidate(r) != nil ||
			r.SourceContext.BuildSelection != model.FindingSourceContextUnverified ||
			r.SourceContext.Purpose != model.FindingSourceContextUnverified {
			t.Fatal("accepted report 1.7 lost closed source/build/purpose semantics")
		}
	})
}
