package detector

import (
	"strings"
	"testing"
)

func inventoryFacts(source, rule string) []string {
	a := ForSource("Inventory.cs", []byte(source))
	filter, ok := a.(RuleFilter)
	if !ok {
		return nil
	}
	var facts []string
	for i := range strings.Split(source, "\n") {
		f, _ := filter.RuleFacts(i+1, rule)
		facts = append(facts, f...)
	}
	return facts
}
func TestCSharpHashFactoriesAndRNGOperations(t *testing.T) {
	source := `using System.Security.Cryptography;
class C {
 object Hash() { return SHA256.Create(); }
 object Legacy() { return SHA1.Create(); }
 void R(byte[] output) {
  using(var rng=RandomNumberGenerator.Create()) {
   rng.GetBytes(output);
  }
  RandomNumberGenerator.Fill(output);
 }
}`
	hash := inventoryFacts(source, "csharp-hash-factory")
	rng := inventoryFacts(source, "csharp-crypto-rng")
	if len(hash) != 2 || len(rng) != 3 {
		t.Fatalf("missing inventory: hash=%v rng=%v", hash, rng)
	}
	for _, fact := range append(hash, rng...) {
		if strings.Contains(fact, "output") {
			t.Fatal("buffer argument retained")
		}
	}
}
func TestCSharpHashRNGOwnershipAndScopeClosure(t *testing.T) {
	for _, source := range []string{
		`class C { object M() { return SHA256.Create(); } }`,
		`using System.Security.Cryptography; class SHA256 {} class C { object M() { return SHA256.Create(); } }`,
		`using RandomNumberGenerator=Other.RNG; class C { void F() { RandomNumberGenerator.Fill(data); } }`,
		`using System.Security.Cryptography; class RandomNumberGenerator {} class C { void F() { RandomNumberGenerator.Fill(data); } }`,
		`namespace System.Security.Cryptography { class SHA256 {} } class C { object F() { return System.Security.Cryptography.SHA256.Create(); } }`,
		`using H=System.Security.Cryptography.SHA256; namespace System.Security.Cryptography { class SHA256 {} } class C { object F() { return H.Create(); } }`,
		`using System.Security.Cryptography; class C { void F() { string text="SHA1.Create(); RandomNumberGenerator.Fill(data)"; } }`,
	} {
		if len(inventoryFacts(source, "csharp-hash-factory"))+len(inventoryFacts(source, "csharp-crypto-rng")) != 0 {
			t.Fatal("unowned/inert call admitted")
		}
	}
	for _, body := range []string{
		`RandomNumberGenerator.GetBytes(a,b);`,
		`RandomNumberGenerator rng=Build(); rng=Other(); rng.GetBytes(data);`,
		`RandomNumberGenerator rng=Build(); Escape(rng); rng.GetBytes(data);`,
		`{ RandomNumberGenerator rng=Build(); } rng.GetBytes(data);`,
		`RandomNumberGenerator rng=Build(); var f=()=>rng.GetBytes(data);`,
	} {
		facts := inventoryFacts("using System.Security.Cryptography; class C { void F(byte[] data) { "+body+" } }", "csharp-crypto-rng")
		for _, fact := range facts {
			if strings.Contains(fact, "source-operation") {
				t.Fatal("unproven receiver gained generation proof")
			}
		}
	}
}
func TestCSharpInventoryKeepsHashAndRandomRolesSeparate(t *testing.T) {
	source := `using System.Security.Cryptography; class C { void F(byte[] data) { SHA256 h=SHA256.Create(); h.ComputeHash(data); new Random().NextBytes(data); } }`
	if len(inventoryFacts(source, "hmac")) != 0 || len(inventoryFacts(source, "csharp-crypto-rng")) != 0 || len(inventoryFacts(source, "csharp-hash-factory")) != 1 {
		t.Fatal("hash/ordinary Random became HMAC or crypto RNG")
	}
}
func TestCSharpQualifiedHashAndRNGFactCopies(t *testing.T) {
	source := `using H=System.Security.Cryptography.SHA512; class C { object M() { return H.Create(); } void F(byte[] data) { global::System.Security.Cryptography.RandomNumberGenerator.Fill(DATA_CANARY); } }`
	a := ForSource("I.cs", []byte(source)).(RuleFilter)
	for _, rule := range []string{"csharp-hash-factory", "csharp-crypto-rng"} {
		f, _ := a.RuleFacts(1, rule)
		if len(f) != 1 || strings.Contains(f[0], "CANARY") {
			t.Fatal("qualified call missing or argument retained")
		}
		f[0] = "changed"
		g, _ := a.RuleFacts(1, rule)
		if g[0] == "changed" {
			t.Fatal("mutable fact alias")
		}
	}
}

func FuzzCSharpInventoryClosedFacts(f *testing.F) {
	f.Add([]byte(`using System.Security.Cryptography; class C { void F(byte[] data) { var rng=RandomNumberGenerator.Create();rng.GetBytes(data);SHA256.Create(); } }`))
	f.Add([]byte(`class SHA256 {} class C { object F() { return SHA256.Create(); } }`))
	f.Add([]byte(`using System.Security.Cryptography; class C { void F(){Rfc2898DeriveBytes.Pbkdf2(password,salt,999,HashAlgorithmName.SHA256,32);} }`))
	f.Add([]byte(`using System.Security.Cryptography; class C { void F(){RSA.Create(1024);new AesGcm(key,8);new Rfc2898DeriveBytes(password,salt,999);} }`))
	f.Add([]byte(`using System.Security.Cryptography; class C { void F(){HMACSHA3_256.HashData(key,data);SHA3_512.TryHashData(data,destination,out written);} }`))
	f.Add([]byte(`global using H=global::System.Security.Cryptography.HMACMD5; namespace A; class C {void F(){new H(key);}}`))
	f.Add([]byte(`namespace A {using System.Security.Cryptography;} namespace B {class C {void F(){SHA256.HashData(data);}}}`))
	f.Add([]byte("#if UNRESOLVED\nusing System.Security.Cryptography;\n#endif\nclass C {void F(){SHA256.HashData(data);}}"))
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a, ok := ForSource("Fuzz.cs", source).(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(string(source), "\n")+1; line++ {
			if cf, ok := a.(ConstructionFilter); ok {
				for _, rule := range []string{"rsa", "aes-block", "aes-gcm", "pbkdf2"} {
					for _, fact := range cf.ConstructionFacts(line, rule) {
						if len(fact) > 220 || strings.ContainsAny(fact, "\r\n") || !strings.Contains(fact, "provenance=bounded-csharp-construction-v1") {
							t.Fatal("unbounded/noncanonical constructor profile")
						}
					}
				}
			}
			for _, rule := range []string{"csharp-hash-factory", "csharp-crypto-rng", "csharp-pbkdf2", "csharp-static-mac", "csharp-static-hash"} {
				facts, _ := a.RuleFacts(line, rule)
				for _, fact := range facts {
					if len(fact) > 180 || strings.ContainsAny(fact, "\r\n") || !strings.Contains(fact, "provenance=bounded-csharp-") {
						t.Fatal("unbounded/noncanonical profile")
					}
				}
			}
		}
	})
}
