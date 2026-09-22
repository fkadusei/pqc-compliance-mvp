//go:build !cgo

package detector

import "testing"

func TestPythonNoCGOFallbackIsExplicit(t *testing.T) {
	a := ForSource("fixture.py", []byte("# comment\nrsa.generate_private_key(key_size=2048)\n"))
	if got := a.Analyze(2, "rsa.generate_private_key(key_size=2048)"); got.Detector != "python-lexical-v1" {
		t.Fatalf("non-cgo adapter=%s", got.Detector)
	}
	if got := a.Analyze(1, "# rsa.generate_private_key()"); got.Searchable != "" {
		t.Fatal("fallback retained comment")
	}
}
