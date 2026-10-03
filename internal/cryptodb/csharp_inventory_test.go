package cryptodb

import "testing"

func TestCSharpHashDigestProfileClosesSubstitution(t *testing.T) {
	fact := "SHA256.Create(<redacted>); hash-factory; declared-digest=SHA-256; provenance=bounded-csharp-hash-v1"
	if CSharpHashFactoryDigest([]string{fact}) != "SHA-256" {
		t.Fatal("declared selector missing")
	}
	for _, bad := range [][]string{{fact, fact}, {"SHA256.Create(<redacted>); hash-factory; declared-digest=MD5; provenance=bounded-csharp-hash-v1"}, {fact + "; secret=CANARY"}} {
		if CSharpHashFactoryDigest(bad) != "" {
			t.Fatal("ambiguous/substituted profile accepted")
		}
	}
}
