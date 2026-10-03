package cryptodb

import "testing"

func TestCSharpConstructionProfileIsClosed(t *testing.T) {
	fact := "RSA.Create(<redacted>); request=3072; digest=unknown; ownership=owned; provenance=bounded-csharp-construction-v1"
	if c := CSharpConstructionParameters([]string{fact}); !c.Valid || !c.Owned || c.KeyBits != 3072 {
		t.Fatal("canonical request missing")
	}
	for _, facts := range [][]string{{fact, fact}, {fact + "; key=CANARY"}, {"RSA.Create(<redacted>); request=3072; digest=unknown; ownership=unresolved; provenance=bounded-csharp-construction-v1"}, {"Aes.Create(<redacted>); request=256; digest=unknown; ownership=owned; provenance=bounded-csharp-construction-v1"}, {"new AesGcm(<redacted>); request=64; digest=unknown; ownership=owned; provenance=bounded-csharp-construction-v1"}} {
		if CSharpConstructionParameters(facts).Valid {
			t.Fatal("substituted or combined profile accepted")
		}
	}
}
