package detector

import (
	"strings"
	"testing"
)

func TestGoRSASignatureDesiredDirectSites(t *testing.T) {
	source := []byte(`package p
import "crypto/rsa"
func F(){rsa.SignPKCS1v15(reader,key,hash,digest);rsa.VerifyPKCS1v15(key,hash,digest,sig);rsa.SignPSS(reader,key,hash,digest,opts);rsa.VerifyPSS(key,hash,digest,sig,opts)}`)
	a := ForSource("F.go", source).(RuleFilter)
	facts, ok := a.RuleFacts(3, "go-rsa-signature")
	if !ok || len(facts) != 4 {
		t.Fatalf("four authored signature sites missing: %v", facts)
	}
}

func TestGoRSASignatureOwnershipAndPrivacy(t *testing.T) {
	for name, source := range map[string]string{
		"alias":          `package p; import r "crypto/rsa"; func F(){r.SignPSS(reader,key,hash,digest,nil)}`,
		"wrapper":        `package p; import "crypto/rsa"; func F(){Observe(rsa.SignPKCS1v15(READER_CANARY,Key("KEY_CANARY"),hash,Digest("DATA_CANARY")))}`,
		"nested private": `package p; import "crypto/rsa"; func F(){rsa.VerifyPKCS1v15(Key("KEY_CANARY"),hash,Digest("DATA_CANARY"),Signature("SIGNATURE_CANARY"))}`,
	} {
		t.Run(name, func(t *testing.T) {
			a := ForSource("F.go", []byte(source))
			filter := a.(RuleFilter)
			facts, _ := filter.RuleFacts(1, "go-rsa-signature")
			if len(facts) != 1 || strings.Contains(strings.Join(a.Analyze(1, source).Facts, " ")+a.Analyze(1, source).Searchable+a.Analyze(1, source).Raw, "CANARY") {
				t.Fatal("missing source or private argument leakage")
			}
			facts[0] = "changed"
			again, _ := filter.RuleFacts(1, "go-rsa-signature")
			if again[0] == "changed" {
				t.Fatal("mutable evidence alias")
			}
		})
	}
	for _, source := range []string{
		`package p; import "example.test/rsa"; func F(){rsa.SignPSS(r,k,h,d,o)}`,
		`package p; import "crypto/rsa"; func F(rsa Other){rsa.SignPSS(r,k,h,d,o)}`,
		`package p; import "crypto/rsa"; func F(){rsa:=Other();rsa.SignPSS(r,k,h,d,o)}`,
		`package p; import r "crypto/rsa"; import r "example.test/other"; func F(){r.SignPSS(r,k,h,d,o)}`,
		`package p; import . "crypto/rsa"; func F(){SignPSS(r,k,h,d,o)}`,
		`package p; import "crypto/rsa"; func F(){f:=rsa.SignPSS;f(r,k,h,d,o)}`,
		`package p; import "crypto/rsa"; var note="rsa.SignPSS(r,k,h,d,o)"`,
		"package p\nimport \"crypto/rsa\"\n// rsa.SignPSS(r,k,h,d,o)\nfunc F(){}",
	} {
		a := ForSource("F.go", []byte(source))
		if filter, ok := a.(RuleFilter); ok {
			for i := 1; i <= strings.Count(source, "\n")+1; i++ {
				facts, _ := filter.RuleFacts(i, "go-rsa-signature")
				if len(facts) != 0 {
					t.Fatal("unowned/inert call gained standard RSA source authority")
				}
			}
		}
	}
}

func TestGoRSADigestAndPSSOverrideSemantics(t *testing.T) {
	for _, tc := range []struct{ call, role, digest string }{
		{`rsa.SignPKCS1v15(r,k,crypto.SHA256,d)`, "signing", "SHA-256"},
		{`rsa.VerifyPKCS1v15(k,crypto.SHA1,d,s)`, "verification", "SHA-1"},
		{`rsa.SignPSS(r,k,crypto.SHA256,d,nil)`, "signing", "SHA-256"},
		{`rsa.SignPSS(r,k,crypto.SHA256,d,opts)`, "signing", "unknown"},
		{`rsa.SignPSS(r,k,crypto.SHA256,d,&rsa.PSSOptions{Hash:crypto.MD5})`, "signing", "MD5"},
		{`rsa.SignPSS(r,k,crypto.SHA256,d,&rsa.PSSOptions{SaltLength:rsa.PSSSaltLengthEqualsHash})`, "signing", "SHA-256"},
		{`rsa.SignPSS(r,k,crypto.SHA256,d,&rsa.PSSOptions{Hash:0})`, "signing", "SHA-256"},
		{`rsa.SignPSS(r,k,crypto.SHA256,d,&rsa.PSSOptions{Hash:crypto.SHA256,Hash:crypto.MD5})`, "signing", "unknown"},
		{`rsa.VerifyPSS(k,crypto.SHA256,d,s,&rsa.PSSOptions{Hash:crypto.MD5})`, "verification", "SHA-256"},
		{`rsa.SignPKCS1v15(r,k,0,d)`, "signing", "raw"},
		{`rsa.SignPSS(r,k,h)`, "unresolved", "unknown"},
	} {
		source := `package p; import "crypto/rsa"; import "crypto"; func F(){` + tc.call + `}`
		a := ForSource("F.go", []byte(source)).(RuleFilter)
		facts, _ := a.RuleFacts(1, "go-rsa-signature")
		if len(facts) != 1 || !strings.Contains(facts[0], "role="+tc.role+"; digest="+tc.digest+";") {
			t.Fatalf("hash/role differs: %v", facts)
		}
	}
	source := `package p; import "crypto/rsa"; import "crypto"; func F(crypto Other){rsa.SignPKCS1v15(r,k,crypto.SHA256,d)}`
	facts, _ := ForSource("F.go", []byte(source)).(RuleFilter).RuleFacts(1, "go-rsa-signature")
	if !strings.Contains(facts[0], "digest=unknown;") {
		t.Fatal("shadowed hash selector became algorithm proof")
	}
}

func FuzzGoRSASignatureClosedFacts(f *testing.F) {
	f.Add([]byte(`package p; import "crypto/rsa"; import "crypto"; func F(){rsa.SignPSS(r,k,crypto.SHA256,d,nil)}`))
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("F.go", source)
		filter, ok := a.(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(string(source), "\n")+1; line++ {
			facts, _ := filter.RuleFacts(line, "go-rsa-signature")
			for _, fact := range facts {
				if len(fact) > 180 || !strings.Contains(fact, "(<redacted>); role=") || !strings.HasSuffix(fact, "provenance=bounded-go-rsa-signature-v1") {
					t.Fatal("non-canonical/argument-bearing signature evidence")
				}
			}
		}
	})
}
