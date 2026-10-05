package detector

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

func TestOpenSSLRSASourceAdmitsOnlyOwnedCalls(t *testing.T) {
	tests := []struct {
		name, source string
		want         int
	}{
		{"allocation", "#include <openssl/rsa.h>\nRSA *f(void) { return RSA_new(); }", 1},
		{"generation", "#include <openssl/rsa.h>\nint f(RSA *r, BIGNUM *e) { return RSA_generate_key_ex(r,2048,e,NULL); }", 1},
		{"evp-generation", "#include <openssl/evp.h>\nEVP_PKEY *f(void) { return EVP_RSA_gen(3072); }", 1},
		{"evp-context", "#include <openssl/evp.h>\nEVP_PKEY_CTX *f(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA,NULL); }", 1},
		{"evp-name", "#include <openssl/evp.h>\nEVP_PKEY_CTX *f(void) { return EVP_PKEY_CTX_new_from_name(NULL,\"RSA\",NULL); }", 1},
		{"configuration", "#include <openssl/evp.h>\nint f(EVP_PKEY_CTX *c) { return EVP_PKEY_CTX_set_rsa_keygen_bits(c,2048); }", 1},
		{"no-header", "RSA *f(void) { return RSA_new(); }", 0},
		{"quoted-header", "const char *note=\"#include <openssl/rsa.h>\";\nRSA *f(void) { return RSA_new(); }", 0},
		{"macro", "#include <openssl/rsa.h>\n#define RSA_new() fake()\nRSA *f(void) { return RSA_new(); }", 0},
		{"function-shadow", "#include <openssl/rsa.h>\nstatic RSA *RSA_new(void) { return fake(); }\nRSA *f(void) { return RSA_new(); }", 0},
		{"wrong-algorithm", "#include <openssl/evp.h>\nEVP_PKEY_CTX *f(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_EC,NULL); }", 0},
		{"member-lookalike", "#include <openssl/rsa.h>\nvoid f(void) { fake.RSA_new(); }", 0},
		{"comment", "#include <openssl/rsa.h>\n// RSA_new();", 0},
		{"string", "#include <openssl/rsa.h>\nconst char *s=\"RSA_new()\";", 0},
		{"declaration", "#include <openssl/rsa.h>\nRSA *RSA_new(void);", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := ForSource("fixture.c", []byte(tc.source))
			got := 0
			for line := 1; line <= strings.Count(tc.source, "\n")+1; line++ {
				facts, _ := a.(RuleFilter).RuleFacts(line, cryptodb.OpenSSLRSASourceRule)
				for _, fact := range facts {
					if !cryptodb.OpenSSLRSASourceParameters([]string{fact}).Valid {
						t.Fatalf("unvalidated fact: %s", fact)
					}
				}
				got += len(facts)
			}
			if got != tc.want {
				t.Fatalf("owned source calls=%d want=%d", got, tc.want)
			}
		})
	}
}

func TestOpenSSLLexicalFiltersDescriptionsButRetainsActualAlgorithm(t *testing.T) {
	source := []byte(`#include <openssl/evp.h>
const char *note = "EVP_PKEY_CTX_set_rsa_keygen_bits()";
EVP_CIPHER *cipher(void) { return EVP_CIPHER_fetch(NULL, "AES-256-GCM", "PROVIDER_CANARY"); }
int configure(EVP_PKEY_CTX *ctx) { return EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072); }
`)
	a, ok := newCStyleAnalyzer(".c", source)
	if !ok {
		t.Fatal("lexical analyzer unavailable")
	}
	if got := a.Analyze(2, ""); strings.Contains(got.Searchable, "rsa_keygen") || len(got.Facts) != 0 {
		t.Fatalf("quoted operation became a lexical call: %+v", got)
	}
	call := a.Analyze(3, "")
	joined := strings.Join(call.Facts, " ")
	if !strings.Contains(joined, "AES-256-GCM") || strings.Contains(joined, "PROVIDER_CANARY") || call.Detector != "c-family-lexical-v2" {
		t.Fatalf("public selector or secret-safe fact changed: %+v", call)
	}
	wrapper := ForSource("fixture.c", source)
	if facts, restricted := wrapper.(RuleFilter).RuleFacts(4, "rsa"); !restricted || strings.Contains(strings.Join(facts, " "), "rsa_keygen") {
		t.Fatalf("configuration request also became generic RSA use: %v", facts)
	}
}

func TestOpenSSLRSABudgetClosesPartialFile(t *testing.T) {
	for _, source := range []string{
		"#include <openssl/rsa.h>\nRSA_new(",
		"#include <openssl/rsa.h>\nRSA_generate_key_ex(r," + strings.Repeat("x", 17*1024) + ",e,NULL);",
		"#include <openssl/rsa.h>\n" + strings.Repeat("RSA_new();", maxOpenSSLRSAFacts+1),
	} {
		a := ForSource("fixture.c", []byte(source))
		if b, ok := a.(AnalysisBudget); !ok || !b.BudgetExceeded() {
			t.Fatal("malformed or over-budget OpenSSL source did not close coverage")
		}
	}
}

func FuzzOpenSSLRSASourceFactsClosed(f *testing.F) {
	f.Add("#include <openssl/rsa.h>\nRSA *f(void) { return RSA_new(); }")
	f.Add("#include <openssl/rsa.h>\nint f(RSA *r, BIGNUM *e) { return RSA_generate_key_ex(r,2048,e,NULL); }")
	f.Add("#include <openssl/rsa.h>\n#define RSA_new() fake()\nRSA *f(void) { return RSA_new(); }")
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("fuzz.c", []byte(source))
		filter, ok := a.(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(source, "\n")+1; line++ {
			facts, _ := filter.RuleFacts(line, cryptodb.OpenSSLRSASourceRule)
			for _, fact := range facts {
				if !cryptodb.OpenSSLRSASourceParameters([]string{fact}).Valid || strings.Contains(fact, "KEY_CANARY") || len(fact) > 196 {
					t.Fatalf("unsafe OpenSSL source fact: %q", fact)
				}
			}
		}
	})
}
