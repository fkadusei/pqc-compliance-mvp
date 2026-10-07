package report

import (
	"bytes"
	"encoding/json"
	"testing"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/model"
)

// FuzzLocalSourceRolesJSON checks the local review artifact, not a signed
// report or production action decision. Acceptance must remain bounded,
// duplicate-free and stable under a typed JSON round trip.
func FuzzLocalSourceRolesJSON(f *testing.F) {
	good, err := json.Marshal(localSourceRolesFixture())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"finding_count":2,"finding_count":2}`))
	f.Add([]byte(`{"entries":[{"file":"secret-token_test.go"}]}`))
	f.Add([]byte(`{"entries":[[[[[[[[[[[]]]]]]]]]]]}`))
	f.Add([]byte("\xff"))
	f.Fuzz(func(t *testing.T, body []byte) {
		err := ValidateLocalSourceRolesJSON(body)
		if err != nil {
			return
		}
		if len(body) == 0 || len(body) > localSourceRolesMaxJSONBytes || !utf8.Valid(body) || !json.Valid(body) || uniqueLocalSourceRolesJSON(body) != nil {
			t.Fatal("unbounded or ambiguous local role JSON was accepted")
		}
		var detail model.LocalSourceRoles
		if json.Unmarshal(body, &detail) != nil || detail.FindingCount != detail.GoTestSourceCount+detail.UnresolvedCount ||
			detail.FindingCount != detail.Withheld+len(detail.Entries) || len(detail.Entries) > model.LocalSourceRolesMaxEntries {
			t.Fatal("accepted local role JSON lost conservative counts")
		}
		canonical, err := json.Marshal(detail)
		if err != nil || ValidateLocalSourceRolesJSON(canonical) != nil ||
			bytes.Contains(canonical, []byte("PRIVATE KEY")) {
			t.Fatal("accepted local role JSON changed meaning after normalization")
		}
	})
}
