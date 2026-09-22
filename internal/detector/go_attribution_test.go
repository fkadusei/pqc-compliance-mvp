package detector

import (
	"strings"
	"testing"
)

func TestGoPrimitiveAttributionRequiresExactImportAndUnshadowedCall(t *testing.T) {
	for _, tc := range []struct {
		name, source, rule string
		line               int
		want               bool
	}{
		{"rsa", "package p\nimport \"crypto/rsa\"\nfunc f(){rsa.GenerateKey(r,2048)}", "rsa", 3, true},
		{"rsa-alias", "package p\nimport crsa \"crypto/rsa\"\nfunc f(){crsa.GenerateKey(r,2048)}", "rsa", 3, true},
		{"duplicate-import", "package p\nimport rsa \"example.invalid/notcrypto\"\nimport rsa \"crypto/rsa\"\nfunc f(){rsa.GenerateKey(r,2048)}", "rsa", 4, false},
		{"unrelated", "package p\nimport rsa \"example.invalid/notcrypto\"\nfunc f(){rsa.GenerateKey(r,2048)}", "rsa", 3, false},
		{"basename-lookalike", "package p\nimport \"example.invalid/rsa\"\nfunc f(){rsa.GenerateKey(r,2048)}", "rsa", 3, false},
		{"shadow", "package p\nimport \"crypto/rsa\"\nfunc f(rsa SomeType){rsa.GenerateKey(r,2048)}", "rsa", 3, false},
		{"local-shadow", "package p\nimport \"crypto/rsa\"\nfunc f(){rsa:=local; rsa.GenerateKey(r,2048)}", "rsa", 3, false},
		{"ecdsa-not-dsa", "package p\nimport \"crypto/ecdsa\"\nfunc f(){ecdsa.GenerateKey(c,r)}", "dsa", 3, false},
		{"dsa", "package p\nimport \"crypto/dsa\"\nfunc f(){dsa.GenerateParameters(p,r,s)}", "dsa", 3, true},
		{"string", "package p\nimport \"crypto/rsa\"\nfunc f(){println(\"rsa.GenerateKey(r,2048)\")}", "rsa", 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := newGoASTAnalyzer([]byte(tc.source))
			if !ok {
				t.Fatal("fixture parse failed")
			}
			filter := a.(RuleFilter)
			if filter.AllowsRule(tc.line, tc.rule) != tc.want {
				t.Fatal("wrong primitive attribution")
			}
		})
	}
}

func TestGoRestrictedFactsExcludeUnrelatedSameLineCall(t *testing.T) {
	source := []byte("package p\nimport good \"crypto/rsa\"\nimport rsa \"example.invalid/notcrypto\"\nfunc f(){rsa.GenerateKey(r,1024);good.GenerateKey(r,3072)}")
	a, ok := newGoASTAnalyzer(source)
	if !ok {
		t.Fatal("parse failed")
	}
	facts, restricted := a.(RuleFilter).RuleFacts(4, "rsa")
	if !restricted || len(facts) != 1 || !strings.Contains(facts[0], "3072") || strings.Contains(facts[0], "1024") {
		t.Fatal("unrelated call contaminated trusted facts")
	}
	facts[0] = "tampered"
	again, _ := a.(RuleFilter).RuleFacts(4, "rsa")
	if again[0] == "tampered" {
		t.Fatal("mutable analyzer facts escaped")
	}
}

func TestMalformedGoRetainsExplicitFallback(t *testing.T) {
	a := ForSource("broken.go", []byte("rsa.GenerateKey(reader,2048)"))
	if _, ok := a.(RuleFilter); ok {
		t.Fatal("fallback pretended to verify import authority")
	}
	if a.Analyze(1, "rsa.GenerateKey(reader,2048)").Detector != "pattern-fallback" {
		t.Fatal("fallback provenance lost")
	}
}

func FuzzGoRuleAttribution(f *testing.F) {
	f.Add("package p\nimport rsa \"crypto/rsa\"\nfunc f(){rsa.GenerateKey(r,2048)}")
	f.Add("package p\nimport \"crypto/ecdsa\"\nfunc f(){ecdsa.GenerateKey(c,r)}")
	f.Add("package p\nimport (\"crypto/aes\";\"crypto/cipher\")\nfunc f(){b,_:=aes.NewCipher(k);cipher.NewGCMWithTagSize(b,8)}")
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("source.go", []byte(source))
		for i, line := range strings.Split(source, "\n") {
			_ = a.Analyze(i+1, line)
			if filter, ok := a.(RuleFilter); ok {
				for _, rule := range []string{"rsa", "dsa", "ecc", "aes-block", "gcm-block", "aes-gcm"} {
					facts, restricted := filter.RuleFacts(i+1, rule)
					if restricted && filter.AllowsRule(i+1, rule) != (len(facts) > 0) {
						t.Fatal("inconsistent Go rule admission")
					}
				}
			}
		}
	})
}
