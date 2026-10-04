package cryptodb

import "testing"

func TestCSharpStaticClosedProfiles(t *testing.T) {
	f := "HMACSHA3_256.HashData(<redacted>); static-role=source-call; ownership=owned; provenance=bounded-csharp-static-v1"
	if c := CSharpStaticParameters([]string{f}); !c.Valid || !c.Source || !c.Owned || c.Digest != "SHA3-256" || c.Rule != "csharp-static-mac" {
		t.Fatal("closed selector missing")
	}
	for _, facts := range [][]string{{f, f}, {f + "; key=CANARY"}, {"HMACSHA3_256.HashData(<redacted>); static-role=source-call; ownership=unresolved; provenance=bounded-csharp-static-v1"}, {"HMACSHA3_999.HashData(<redacted>); static-role=source-call; ownership=owned; provenance=bounded-csharp-static-v1"}} {
		if CSharpStaticParameters(facts).Valid {
			t.Fatal("ambiguous/substituted profile accepted")
		}
	}
}
