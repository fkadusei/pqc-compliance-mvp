//go:build !cgo

package detector

import "testing"

func TestPythonNoCGOFallbackIsExplicit(t *testing.T) {
	a := ForSource("fixture.py", []byte("# comment\nrsa.generate_private_key(key_size=2048)\n"))
	if got := a.Analyze(2, "rsa.generate_private_key(key_size=2048)"); got.Detector != "python-lexical-v2" {
		t.Fatalf("non-cgo adapter=%s", got.Detector)
	}
	if got := a.Analyze(1, "# rsa.generate_private_key()"); got.Searchable != "" {
		t.Fatal("fallback retained comment")
	}
}

func TestPythonNoCGOFStringCryptoExpressionClosesCoverage(t *testing.T) {
	a := ForSource("fixture.py", []byte("label = f\"{rsa.generate_private_key(key_size=2048)}\"\n"))
	if b, ok := a.(AnalysisBudget); !ok || !b.BudgetExceeded() || a.Analyze(1, "").Searchable != "" {
		t.Fatal("non-cgo fallback silently lost a crypto-shaped f-string expression")
	}
}
