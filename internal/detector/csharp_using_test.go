package detector

import (
	"strings"
	"testing"
)

func TestCSharpUsingScopeAndGlobalForms(t *testing.T) {
	for _, source := range []string{
		`global using global::System.Security.Cryptography; class C { void F(){SHA256.HashData(data);} }`,
		`global using H=global::System.Security.Cryptography.SHA256; class C { void F(){H.HashData(data);} }`,
		`using global::System.Security.Cryptography; namespace A; class C { void F(){SHA256.HashData(data);} }`,
		`namespace A; using H=global::System.Security.Cryptography.SHA256; class C { void F(){H.HashData(data);} }`,
		`namespace A { using global::System.Security.Cryptography; namespace B { class C { void F(){SHA256.HashData(data);} } } }`,
		`namespace A { using H=global::System.Security.Cryptography.SHA256; class C { void F(){H.HashData(data);} } }`,
		"using System.Security.Cryptography;\nclass C {void F(){\n#if FRAMEWORK\nSHA256.HashData(data);\n#endif\n}}",
	} {
		facts := inventoryFacts(source, "csharp-static-hash")
		if len(facts) != 1 || !strings.Contains(facts[0], "ownership=owned") {
			t.Fatalf("declared scope not admitted: %v", facts)
		}
	}
	for _, source := range []string{
		`namespace A { using System.Security.Cryptography; } namespace B { class C { void F(){SHA256.HashData(data);} } }`,
		`namespace A { using H=System.Security.Cryptography.SHA256; } namespace B { class C { void F(){H.HashData(data);} } }`,
		`class C { void F(){using System.Security.Cryptography;SHA256.HashData(data);} }`,
		`namespace A { global using System.Security.Cryptography; class C { void F(){SHA256.HashData(data);} } }`,
		`class C {} using System.Security.Cryptography; class D { void F(){SHA256.HashData(data);} }`,
		"#if UNRESOLVED\nusing System.Security.Cryptography;\n#endif\nclass C {void F(){SHA256.HashData(data);}}",
		`global using H=Other.SHA256; class C {void F(){H.HashData(data);}}`,
		`global using H=System.Security.Cryptography.SHA256; using H=System.Security.Cryptography.SHA256; class C {void F(){H.HashData(data);}}`,
		`global using H=System.Security.Cryptography.SHA256; namespace A {using H=Other.SHA256; class C {void F(){H.HashData(data);}}}`,
		`global using H=System.Security.Cryptography.SHA256; class H {} class C {void F(){H.HashData(data);}}`,
		`global using static System.Security.Cryptography.SHA256; class C {void F(){HashData(data);}}`,
		`using System; global using System.Security.Cryptography; class C {void F(){SHA256.HashData(data);}}`,
	} {
		for _, fact := range inventoryFacts(source, "csharp-static-hash") {
			if strings.Contains(fact, "ownership=owned") {
				t.Fatalf("scope/ambiguity invented ownership: %s", source)
			}
		}
	}
}

func TestCSharpGlobalAliasesAcrossCryptoFamilies(t *testing.T) {
	source := `global using M=global::System.Security.Cryptography.HMACMD5;
global using R=global::System.Security.Cryptography.RSA;
global using K=global::System.Security.Cryptography.Rfc2898DeriveBytes;
global using H=global::System.Security.Cryptography.HashAlgorithmName;
class C { void F(){new M(KEY_CANARY);R.Create(1024);K.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,999,H.SHA256,32);} }`
	_, factories := csharpHMACOperations(source)
	if len(factories) != 1 || !strings.HasPrefix(factories[0], "HMACMD5(); factory-observation") {
		t.Fatalf("global alias factory missing: %v", factories)
	}
	for _, rule := range []string{"rsa", "csharp-pbkdf2"} {
		facts := inventoryFacts(source, rule)
		if len(facts) != 1 || strings.Contains(facts[0], "CANARY") {
			t.Fatalf("missing/private family %s: %v", rule, facts)
		}
	}
}

func TestCSharpUsingBoundsAndEmptyAliases(t *testing.T) {
	for _, source := range []string{`using H=;`, strings.Repeat("using System.Security.Cryptography;\n", 129), strings.Repeat("namespace N{", 65) + strings.Repeat("}", 65)} {
		c, ok := newJavaConfiguration([]byte(source))
		if !ok {
			continue
		}
		u := newCSharpUsingContext(c)
		if len(u.directives) != 0 {
			t.Fatal("unsupported/budget context gained directives")
		}
	}
}
