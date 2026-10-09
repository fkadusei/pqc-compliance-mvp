package actionproposal

import (
	"bytes"
	"testing"

	"github.com/example/pqcscan/internal/jsonbound"
)

// FuzzActionReviewJSON exercises only the non-issuing review parser. It never
// scans a target, changes posture or admits a hosted result.
func FuzzActionReviewJSON(f *testing.F) {
	r := proposalReport(f)
	valid, err := MarshalCandidate(r)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range [][]byte{
		valid,
		bytes.Replace(valid, []byte(`"authority":"NONE"`), []byte(`"authority":"NONE","authority":"NONE"`), 1),
		[]byte(`{"unexpected":"PRIVATE KEY CANARY"}`),
		{0xff},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > MaxProposalBytes {
			return // exact byte limit is exercised by unit tests
		}
		candidate, err := ParseCandidate(body, r)
		if err != nil {
			if bytes.Contains(body, []byte("PRIVATE KEY CANARY")) && bytes.Contains([]byte(err.Error()), []byte("PRIVATE KEY CANARY")) {
				t.Fatal("proposal parser reflected private-material canary")
			}
			return
		}
		if jsonbound.Validate(body, MaxProposalBytes, maxProposalDepth, maxProposalTokens) != nil ||
			ValidateCandidate(r, candidate) != nil {
			t.Fatal("proposal parser admitted ambiguous or unbound review data")
		}
	})
}
