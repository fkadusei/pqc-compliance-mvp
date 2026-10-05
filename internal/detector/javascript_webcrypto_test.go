package detector

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

func TestWebCryptoOwnedCallsAndDenials(t *testing.T) {
	tests := []struct {
		name, source string
		want         int
	}{
		{"global", `crypto.subtle.sign('HMAC',key,data);`, 1},
		{"qualified-global", `globalThis.crypto.subtle.encrypt('RSA-OAEP',key,data);`, 1},
		{"alias", `const s=globalThis.crypto.subtle; s.sign('HMAC',key,data);`, 1},
		{"typed-alias", `const s: SubtleCrypto=globalThis.crypto.subtle; s.sign('HMAC',key,data);`, 1},
		{"type-index-is-inert", `type Shape = KeyDescriptor['subtle']; crypto.subtle.sign('HMAC',key,data);`, 1},
		{"named-node", `import {webcrypto as wc} from 'node:crypto'; wc.subtle.encrypt('RSA-OAEP',key,data);`, 1},
		{"namespace-node", `import * as nc from 'node:crypto'; nc.webcrypto.subtle.decrypt('RSA-OAEP',key,data);`, 1},
		{"fake-receiver", `fake.subtle.sign('HMAC',key,data);`, 0},
		{"shadowed-global", `const crypto={subtle:fake}; crypto.subtle.sign('HMAC',key,data);`, 0},
		{"wrong-module", `import {webcrypto as wc} from 'wrong'; wc.subtle.encrypt('RSA-OAEP',key,data);`, 0},
		{"escaped-alias", `const s=crypto.subtle; use(s); s.sign('HMAC',key,data);`, 0},
		{"mutation", `crypto.subtle=other; crypto.subtle.sign('HMAC',key,data);`, 0},
		{"method-mutation", `crypto.subtle.sign=other; crypto.subtle.sign('HMAC',key,data);`, 0},
		{"comment", `// crypto.subtle.sign('HMAC',key,data)`, 0},
		{"string", `const message="crypto.subtle.sign('HMAC',key,data)";`, 0},
		{"template-text", "const message=`crypto.subtle.sign('HMAC',key,data)`;", 0},
		{"escaped-identifier", `crypto.\u0073ubtle.sign('HMAC',key,data);`, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := "test.js"
			if strings.Contains(tc.source, ": SubtleCrypto") || strings.HasPrefix(tc.source, "type Shape") {
				path = "test.ts"
			}
			a := ForSource(path, []byte(tc.source))
			facts, restricted := a.(RuleFilter).RuleFacts(1, cryptodb.JavaScriptWebCryptoRule)
			if len(facts) != tc.want || tc.want > 0 && !restricted {
				t.Fatalf("facts=%q want=%d", facts, tc.want)
			}
			for _, fact := range facts {
				if !cryptodb.WebCryptoSourceParameters([]string{fact}).Valid {
					t.Fatalf("invalid fact: %s", fact)
				}
			}
		})
	}
}

func TestWebCryptoMalformedAndBudgetClose(t *testing.T) {
	for _, source := range []string{
		`crypto.subtle.sign('HMAC',key,data`,
		`crypto.subtle.sign('HMAC',key,` + strings.Repeat("x", 17*1024) + `);`,
		strings.Repeat(`crypto.subtle.sign('HMAC',key,data);`, 1025),
	} {
		a := ForSource("test.js", []byte(source))
		if b, ok := a.(AnalysisBudget); !ok || !b.BudgetExceeded() {
			t.Fatal("malformed/oversized WebCrypto source did not close coverage")
		}
	}
}

func TestWebCryptoDynamicSignDoesNotBecomeMAC(t *testing.T) {
	a := ForSource("dynamic.ts", []byte("crypto.subtle.sign(chosenAlgorithm,key,data);"))
	facts, restricted := a.(RuleFilter).RuleFacts(1, cryptodb.JavaScriptWebCryptoRule)
	if !restricted || len(facts) != 1 || !strings.Contains(facts[0], "role=unresolved; selector=unknown; digest=unknown") {
		t.Fatalf("dynamic sign acquired a MAC role: %v", facts)
	}
}

func FuzzWebCryptoFactsAreClosed(f *testing.F) {
	f.Add("crypto.subtle.sign('HMAC',key,data);")
	f.Add("const s: SubtleCrypto=globalThis.crypto.subtle; s.encrypt('RSA-OAEP',key,data);")
	f.Add("fake.subtle.sign('HMAC',key,data);")
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("fuzz.ts", []byte(source))
		filter, ok := a.(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(source, "\n")+1; line++ {
			facts, _ := filter.RuleFacts(line, cryptodb.JavaScriptWebCryptoRule)
			for _, fact := range facts {
				if !cryptodb.WebCryptoSourceParameters([]string{fact}).Valid || strings.Contains(fact, "KEY_CANARY") || len(fact) > 220 {
					t.Fatalf("unsafe WebCrypto fact: %q", fact)
				}
			}
		}
	})
}
