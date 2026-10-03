package cryptodb

import "testing"

func TestCSharpPBKDF2ClosedProfile(t *testing.T) {
	fact := "Rfc2898DeriveBytes.Pbkdf2(<redacted>); iterations=999; digest=SHA-256; role=source-call; provenance=bounded-csharp-pbkdf2-v1"
	n, d, invalid, valid := CSharpPBKDF2Parameters([]string{fact})
	if !valid || invalid || n != 999 || d != "SHA-256" {
		t.Fatal("valid public profile rejected")
	}
	for _, facts := range [][]string{{fact, fact}, {fact + "; password=CANARY"}, {"Rfc2898DeriveBytes.Pbkdf2(<redacted>); iterations=1000000001; digest=SHA-256; role=source-call; provenance=bounded-csharp-pbkdf2-v1"}, {"Rfc2898DeriveBytes.Pbkdf2(<redacted>); iterations=0; digest=SHA-256; role=source-call; provenance=bounded-csharp-pbkdf2-v1"}} {
		if _, _, _, ok := CSharpPBKDF2Parameters(facts); ok {
			t.Fatal("ambiguous/substituted profile accepted")
		}
	}
}
