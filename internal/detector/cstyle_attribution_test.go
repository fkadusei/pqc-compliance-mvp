package detector

import (
	"strings"
	"testing"
)

func TestJavaLocalTypeDoesNotImpersonateJCA(t *testing.T) {
	source := `class KeyPairGenerator { static Object getInstance(String name) { return name; } }
class Service {
  Object fake() { return KeyPairGenerator.getInstance("RSA"); }
  Object real() throws Exception { return java.security.KeyPairGenerator.getInstance("RSA"); }
}`
	for name, analyzer := range map[string]Analyzer{
		"selected": ForSource("Service.java", []byte(source)),
		"lexical":  mustCStyleAnalyzer(t, ".java", source),
	} {
		t.Run(name, func(t *testing.T) {
			lines := strings.Split(source, "\n")
			fake := analyzer.Analyze(3, lines[2])
			if strings.Contains(fake.Searchable, "KeyPairGenerator.getInstance") || containsFact(fake.Facts, "KeyPairGenerator.getInstance") {
				t.Fatalf("local Java class impersonated JCA: %+v", fake)
			}
			real := analyzer.Analyze(4, lines[3])
			if !containsFact(real.Facts, `java.security.KeyPairGenerator.getInstance("RSA")`) {
				t.Fatalf("qualified JCA call lost: %+v", real)
			}
		})
	}
}

func TestJavaWrongOrAmbiguousImportCannotImpersonateJCA(t *testing.T) {
	for _, imports := range []string{
		"import com.vendor.KeyPairGenerator;",
		"import java.security.KeyPairGenerator;\nimport com.vendor.KeyPairGenerator;",
	} {
		source := imports + `
class Service {
  Object fake() { return KeyPairGenerator.getInstance("RSA"); }
  Object real() throws Exception { return java.security.KeyPairGenerator.getInstance("RSA"); }
}`
		lines := strings.Split(source, "\n")
		fakeLine, realLine := len(lines)-2, len(lines)-1
		for name, analyzer := range map[string]Analyzer{
			"selected": ForSource("Service.java", []byte(source)),
			"lexical":  mustCStyleAnalyzer(t, ".java", source),
		} {
			fake := analyzer.Analyze(fakeLine, lines[fakeLine-1])
			if strings.Contains(fake.Searchable, "KeyPairGenerator.getInstance") || containsFact(fake.Facts, "KeyPairGenerator.getInstance") {
				t.Fatalf("%s wrong or ambiguous Java import became JCA: %+v", name, fake)
			}
			real := analyzer.Analyze(realLine, lines[realLine-1])
			if !containsFact(real.Facts, `java.security.KeyPairGenerator.getInstance("RSA")`) {
				t.Fatalf("%s qualified JCA call lost: %+v", name, real)
			}
		}
	}
}

func TestJavaLookalikeReceiverCannotMatchRuleSubstring(t *testing.T) {
	source := `import java.security.KeyPairGenerator;
class Service { Object fake() { return logKeyPairGenerator.getInstance("RSA"); } }`
	line := strings.Split(source, "\n")[1]
	for name, analyzer := range map[string]Analyzer{
		"selected": ForSource("Service.java", []byte(source)),
		"lexical":  mustCStyleAnalyzer(t, ".java", source),
	} {
		got := analyzer.Analyze(2, line)
		if got.Searchable != "" || len(got.Facts) != 0 {
			t.Fatalf("%s lookalike receiver was searchable: %+v", name, got)
		}
	}
}

func TestJavaStaticImportRequiresExactFrameworkClass(t *testing.T) {
	for _, tc := range []struct {
		importPath string
		wantFact   bool
	}{
		{"java.security.KeyPairGenerator.getInstance", true},
		{"com.vendor.KeyPairGenerator.getInstance", false},
	} {
		source := "import static " + tc.importPath + ";\nclass Service { Object key() throws Exception { return getInstance(\"RSA\"); } }"
		line := strings.Split(source, "\n")[1]
		for name, analyzer := range map[string]Analyzer{
			"selected": ForSource("Service.java", []byte(source)),
			"lexical":  mustCStyleAnalyzer(t, ".java", source),
		} {
			got := analyzer.Analyze(2, line)
			has := containsFact(got.Facts, `KeyPairGenerator.getInstance("RSA")`)
			if has != tc.wantFact {
				t.Fatalf("%s static-import authority mismatch for %s: %+v", name, tc.importPath, got)
			}
		}
	}
}

func TestCSharpLocalTypeAndSameLineFrameworkCall(t *testing.T) {
	source := `using RealRsa = System.Security.Cryptography.RSA;
using FakeRsa = Other.RSA;
class RSA { public static object Create() { return new object(); } }
class Service {
  object Build() { var fake = RSA.Create(); return System.Security.Cryptography.RSA.Create(); }
  object Alias() { return RealRsa.Create(); }
  object Unrelated() { return FakeRsa.Create(); }
  string Note = "RSA.Create() migration documentation";
  object WrongNamespace() { return Other.RSA.Create(); }
}`
	for name, analyzer := range map[string]Analyzer{
		"selected": ForSource("Service.cs", []byte(source)),
		"lexical":  mustCStyleAnalyzer(t, ".cs", source),
	} {
		t.Run(name, func(t *testing.T) {
			lines := strings.Split(source, "\n")
			mixed := analyzer.Analyze(5, lines[4])
			if strings.Contains(mixed.Searchable, "fake = RSA.Create") || containsFact(mixed.Facts, "var fake = RSA.Create") {
				t.Fatalf("local C# type survived attribution filter: %+v", mixed)
			}
			if !containsFact(mixed.Facts, "System.Security.Cryptography.RSA.Create()") && !containsFact(mixed.Facts, "RSA.Create(<redacted>)", "ownership=owned") {
				t.Fatalf("same-line framework call lost: %+v", mixed)
			}
			alias := analyzer.Analyze(6, lines[5])
			if !containsFact(alias.Facts, "RSA.Create()") && !containsFact(alias.Facts, "RSA.Create(<redacted>)", "ownership=owned") {
				t.Fatalf("exact framework alias lost: %+v", alias)
			}
			unrelated := analyzer.Analyze(7, lines[6])
			if containsFact(unrelated.Facts, "RSA.Create()") {
				t.Fatalf("unrelated namespace alias became framework RSA: %+v", unrelated)
			}
			note := analyzer.Analyze(8, lines[7])
			if strings.Contains(note.Searchable, "RSA.Create") || containsFact(note.Facts, "RSA.Create") {
				t.Fatalf("descriptive string became C# crypto: %+v", note)
			}
			wrong := analyzer.Analyze(9, lines[8])
			if wrong.Searchable != "" || len(wrong.Facts) != 0 {
				t.Fatalf("unrelated qualified RSA became framework evidence: %+v", wrong)
			}
		})
	}
}

func TestLocalTypedReceiversRemainUnattributed(t *testing.T) {
	for _, tc := range []struct {
		name, extension, source string
		line                    int
		forbidden               string
	}{
		{
			name: "java", extension: ".java", line: 3, forbidden: "KeyPairGenerator.initialize",
			source: "class KeyPairGenerator { void initialize(String name) {} }\n" +
				"class Service { void use() { KeyPairGenerator local = new KeyPairGenerator();\n" +
				"  local.initialize(\"RSA\"); } }",
		},
		{
			name: "csharp", extension: ".cs", line: 3, forbidden: "RSA.SignData",
			source: "class RSA { public object SignData(byte[] value) { return value; } }\n" +
				"class Service { object use(byte[] value) { RSA local = new RSA();\n" +
				"  return local.SignData(value); } }",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := strings.Split(tc.source, "\n")
			for name, analyzer := range map[string]Analyzer{
				"selected": ForSource("Service"+tc.extension, []byte(tc.source)),
				"lexical":  mustCStyleAnalyzer(t, tc.extension, tc.source),
			} {
				got := analyzer.Analyze(tc.line, lines[tc.line-1])
				if containsFact(got.Facts, tc.forbidden) {
					t.Fatalf("%s local receiver became framework evidence: %+v", name, got)
				}
			}
		})
	}
}

func TestLexicalCSharpIgnoresEscapedDescriptiveStrings(t *testing.T) {
	source := "class Service { string note = \"migration: \\\"RSA.Create()\\\"\"; }\n"
	a := mustCStyleAnalyzer(t, ".cs", source)
	got := a.Analyze(1, strings.TrimSpace(source))
	if strings.Contains(got.Searchable, "RSA.Create") || containsFact(got.Facts, "RSA.Create") {
		t.Fatalf("escaped descriptive string became a call: %+v", got)
	}
}

func TestLexicalGenericCallsCannotLaunderCryptoStrings(t *testing.T) {
	for _, tc := range []struct{ extension, source, unwanted string }{
		{".java", "class Service { void f() { log(\"KeyPairGenerator.getInstance(\\\"RSA\\\")\"); } }", "KeyPairGenerator.getInstance"},
		{".cs", "class Service { void F() { Log(\"RSA.Create()\"); } }", "RSA.Create"},
	} {
		a := mustCStyleAnalyzer(t, tc.extension, tc.source)
		got := a.Analyze(1, tc.source)
		if strings.Contains(got.Searchable, tc.unwanted) || containsFact(got.Facts, tc.unwanted) {
			t.Fatalf("generic call laundered descriptive text in %s: %+v", tc.extension, got)
		}
	}
}

func TestCSharpLocalAesGcmConstructorDoesNotHideQualifiedOne(t *testing.T) {
	source := `using System.Security.Cryptography;
class AesGcm { public AesGcm(byte[] key) {} }
class Service {
  object Fake(byte[] key) { return new AesGcm(key); }
  object Real(byte[] key) { return new System.Security.Cryptography.AesGcm(key); }
}`
	lines := strings.Split(source, "\n")
	for name, analyzer := range map[string]Analyzer{
		"selected": ForSource("Service.cs", []byte(source)),
		"lexical":  mustCStyleAnalyzer(t, ".cs", source),
	} {
		fake := analyzer.Analyze(4, lines[3])
		if strings.Contains(fake.Searchable, "AesGcm") || containsFact(fake.Facts, "AesGcm") {
			t.Fatalf("%s local AES-GCM constructor survived: %+v", name, fake)
		}
		real := analyzer.Analyze(5, lines[4])
		if !containsFact(real.Facts, "System.Security.Cryptography.AesGcm(key)") && !containsFact(real.Facts, "new AesGcm(<redacted>)", "ownership=owned") {
			t.Fatalf("%s qualified AES-GCM constructor lost: %+v", name, real)
		}
	}
}

func mustCStyleAnalyzer(t *testing.T, extension, source string) Analyzer {
	t.Helper()
	analyzer, ok := newCStyleAnalyzer(extension, []byte(source))
	if !ok {
		t.Fatal("lexical analyzer unavailable for valid source")
	}
	return analyzer
}
