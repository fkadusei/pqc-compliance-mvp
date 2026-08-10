package detector

import (
	"strings"
	"testing"
)

func TestCommentOnlyCryptoIsFilteredAcrossFormats(t *testing.T) {
	tests := []struct {
		path   string
		source string
	}{
		{"openssl.cnf", "# X25519MLKEM768 is planned\nGroups = X25519\n"},
		{"settings.ini", "; KeyPairGenerator.getInstance(\"RSA\")\nmode=safe\n"},
		{"service.c", "/* EVP_PKEY_RSA is legacy */\nint main(void) { return 0; }\n"},
		{"service.cs", "// RSA.Create() is documented here\nclass A {}\n"},
		{"service.rs", "// Kyber migration note\nfn main() {}\n"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			a := ForSource(tc.path, []byte(tc.source))
			first := a.Analyze(1, strings.SplitN(tc.source, "\n", 2)[0])
			if first.Searchable != "" {
				t.Fatalf("comment remained searchable: %+v", first)
			}
		})
	}
}

func TestInlineConfigCommentIsFilteredButQuotedHashSurvives(t *testing.T) {
	a := ForSource("openssl.cnf", []byte("Groups = X25519 # ML-KEM planned\nlabel = \"RSA#value\"\n"))
	first := a.Analyze(1, "Groups = X25519 # ML-KEM planned")
	second := a.Analyze(2, `label = "RSA#value"`)
	if first.Searchable != "Groups = X25519 " || second.Searchable != `label = "RSA#value"` {
		t.Fatalf("unexpected config filtering: first=%+v second=%+v", first, second)
	}
}
