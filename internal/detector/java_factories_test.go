package detector

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var javaKeyFactoryFactProfile = regexp.MustCompile(`^KeyGenerator\.getInstance\(<(?:unresolved|configured)>\); factory-observation(?:; configured-algorithm=(?:AES|DES|DESede|ChaCha20|HmacMD5|HmacSHA1|HmacSHA256|HmacSHA384|HmacSHA512))?(?:; configured-key-size-bits=[1-9][0-9]{0,4})?$`)

func TestJavaFactoryAdmissionAndMinimalFacts(t *testing.T) {
	tests := []struct {
		name, prefix, call string
		want               bool
	}{
		{"import", "import javax.crypto.Mac;", "Mac.getInstance(algorithm)", true},
		{"qualified", "", "javax.crypto.Mac.getInstance(secretArgument)", true},
		{"key-generator", "import javax.crypto.KeyGenerator;", "KeyGenerator.getInstance(algorithm)", true},
		{"qualified-generator", "", "javax.crypto.KeyGenerator.getInstance(algorithm)", true},
		{"missing", "", "Mac.getInstance(algorithm)", false},
		{"wildcard", "import javax.crypto.*;", "Mac.getInstance(algorithm)", false},
		{"wrong", "import other.Mac;", "Mac.getInstance(algorithm)", false},
		{"duplicate", "import javax.crypto.Mac;\nimport javax.crypto.Mac;", "Mac.getInstance(algorithm)", false},
		{"same-line-import-conflict", "import javax.crypto.Mac; import other.Mac;", "Mac.getInstance(algorithm)", false},
		{"local", "import javax.crypto.Mac;\nclass Mac {}", "Mac.getInstance(algorithm)", false},
		{"parameter", "import javax.crypto.Mac;", "Mac.getInstance(algorithm)", false},
		{"field", "import javax.crypto.Mac;\nclass Shadow { Object Mac; }", "Mac.getInstance(algorithm)", false},
		{"compact-declarator", "import javax.crypto.Mac;\nclass Shadow { Object other,Mac; }", "Mac.getInstance(algorithm)", false},
		{"bare-lambda", "import javax.crypto.Mac;\nclass Shadow { Object callback=Mac -> Mac; }", "Mac.getInstance(algorithm)", false},
		{"parenthesized-lambda", "import javax.crypto.Mac;\nclass Shadow { Object callback=(Mac)->Mac; }", "Mac.getInstance(algorithm)", false},
		{"type-parameter", "import javax.crypto.Mac;\nclass Shadow<Mac> {}", "Mac.getInstance(algorithm)", false},
		{"qualified-root-shadow", "class Shadow { Object javax; }", "javax.crypto.Mac.getInstance(algorithm)", false},
		{"qualified-root-type", "class javax {}", "javax.crypto.Mac.getInstance(algorithm)", false},
		{"generator-shadow", "import javax.crypto.KeyGenerator;\nclass Shadow { Object KeyGenerator; }", "KeyGenerator.getInstance(algorithm)", false},
		{"generator-wrong", "import other.KeyGenerator;", "KeyGenerator.getInstance(algorithm)", false},
		{"wrong-qualified", "", "other.crypto.Mac.getInstance(algorithm)", false},
		{"own-package", "package  javax.crypto ;\nclass Mac {}", "javax.crypto.Mac.getInstance(algorithm)", false},
		{"empty", "import javax.crypto.Mac;", "Mac.getInstance()", false},
		{"string", "import javax.crypto.Mac;", `log("Mac.getInstance(algorithm)")`, false},
		{"comment", "import javax.crypto.Mac;", "/* Mac.getInstance(algorithm) */ log()", false},
		{"known-hmac", "import javax.crypto.Mac;", `Mac.getInstance("HmacSHA256")`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			param := ""
			if tc.name == "parameter" {
				param = "Object Mac"
			}
			source := tc.prefix + "\nclass Service { Object f(" + param + ") { return " + tc.call + "; } }"
			for mode, a := range map[string]Analyzer{"selected": ForSource("S.java", []byte(source)), "lexical": withJavaFactories(mustCStyleAnalyzer(t, ".java", source), []byte(source))} {
				rule := "java-mac-factory"
				if strings.Contains(tc.name, "generator") {
					rule = "java-key-generator-factory"
				}
				line := strings.Count(tc.prefix, "\n") + 2
				filter := a.(RuleFilter)
				facts, restricted := filter.RuleFacts(line, rule)
				if !restricted || filter.AllowsRule(line, rule) != tc.want || (len(facts) > 0) != tc.want {
					t.Fatalf("%s admitted=%v want=%v", mode, facts, tc.want)
				}
				for _, fact := range facts {
					if strings.Contains(fact, "algorithm)") || strings.Contains(fact, "secretArgument") {
						t.Fatal("argument escaped")
					}
				}
				if len(facts) > 0 {
					original := append([]string(nil), facts...)
					facts[0] = "changed"
					again, _ := filter.RuleFacts(line, rule)
					if !reflect.DeepEqual(again, original) {
						t.Fatal("mutable facts")
					}
				}
			}
		})
	}
}

func TestJavaFactoryBoundsFailInspection(t *testing.T) {
	for _, source := range []string{
		`import javax.crypto.Mac; class S { void f() { Mac.getInstance(x);`,
		`import javax.crypto.Mac; class S { String s="\u004d"; void f() { Mac.getInstance(x); } }`,
		"class S { void f() {" + strings.Repeat("log();", 1025) + "javax.crypto.Mac.getInstance(x); } }",
		"class S { void f() {" + strings.Repeat("(", 257) + strings.Repeat(")", 257) + "; } }",
		"class S { void f() { javax.crypto.Mac.getInstance(" + strings.Repeat("x", 16*1024) + "); } }",
	} {
		if !UnverifiedPatternFallback(ForSource("S.java", []byte(source))) {
			t.Fatal("unsafe syntax/budget did not close file inspection")
		}
	}
}

func TestJavaJCAFactorySelectorsAreBoundedAndVersionedByRule(t *testing.T) {
	source := []byte(`import java.security.MessageDigest;
import javax.crypto.SecretKeyFactory;
class S {
	static final String MODERN = "SHA-256";
	private static String legacy() { return "SHA"; }
	void f(String privateSelector, Object provider) throws Exception {
	    MessageDigest.getInstance("SHA");
    MessageDigest.getInstance("SHA1");
    MessageDigest.getInstance(MODERN);
    MessageDigest.getInstance("MD5", provider);
    MessageDigest.getInstance(privateSelector);
    MessageDigest.getInstance(legacy());
    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
    SecretKeyFactory.getInstance("DES");
    SecretKeyFactory.getInstance(privateSelector, provider);
    MessageDigest.getInstance("PQC_JAVA_FACTORY_SECRET_CANARY");
  }
}`)
	lexical, ok := newCStyleAnalyzer(".java", source)
	if !ok {
		t.Fatal("lexical analyzer unavailable")
	}
	for name, analyzer := range map[string]Analyzer{
		"selected": ForSource("S.java", source),
		"lexical":  withJavaFactories(lexical, source),
	} {
		t.Run(name, func(t *testing.T) {
			filter, ok := analyzer.(RuleFilter)
			if !ok {
				t.Fatal("Java analyzer lacks bounded rule facts")
			}
			versioned, ok := analyzer.(RuleDetector)
			if !ok {
				t.Fatal("Java analyzer lacks rule-specific collector identity")
			}
			want := map[int]struct{ rule, fact string }{
				7:  {"java-hash-factory", "selector=SHA-1; provenance=bounded-java-jca-factory-v1"},
				8:  {"java-hash-factory", "selector=SHA-1; provenance=bounded-java-jca-factory-v1"},
				9:  {"java-hash-factory", "selector=SHA-256; provenance=bounded-java-jca-factory-v1"},
				10: {"java-hash-factory", "selector=MD5; provenance=bounded-java-jca-factory-v1"},
				11: {"java-hash-factory", "selector=unknown; provenance=bounded-java-jca-factory-v1"},
				12: {"java-hash-factory", "selector=SHA-1; provenance=bounded-java-jca-factory-v1"},
				13: {"java-secret-key-factory", "selector=PBKDF2WithHmacSHA1; provenance=bounded-java-jca-factory-v1"},
				14: {"java-secret-key-factory", "selector=DES; provenance=bounded-java-jca-factory-v1"},
				15: {"java-secret-key-factory", "selector=unknown; provenance=bounded-java-jca-factory-v1"},
				16: {"java-hash-factory", "selector=unknown; provenance=bounded-java-jca-factory-v1"},
			}
			for line, expected := range want {
				facts, restricted := filter.RuleFacts(line, expected.rule)
				if !restricted || len(facts) != 1 || !strings.Contains(facts[0], expected.fact) {
					t.Fatalf("line %d facts=%v restricted=%v", line, facts, restricted)
				}
				if got := versioned.DetectorForRule(line, expected.rule); !strings.HasSuffix(got, "-v5") {
					t.Fatalf("new factory rule used old collector identity %q", got)
				}
				if got := versioned.DetectorForRule(line, "rsa"); !strings.HasSuffix(got, "-v4") {
					t.Fatalf("unrelated Java rule changed collector identity %q", got)
				}
				if strings.Contains(facts[0], "privateSelector") || strings.Contains(facts[0], "provider") || strings.Contains(facts[0], "PQC_JAVA_FACTORY_SECRET_CANARY") || strings.Contains(facts[0], "SHA\"") {
					t.Fatalf("raw selector/provider leaked: %v", facts)
				}
			}
		})
	}
}

func TestJavaJCAFactoryAdmissionRejectsLookalikesAndNames(t *testing.T) {
	cases := []struct {
		name, prefix, call string
	}{
		{"unimported-simple-name", "", "MessageDigest.getInstance(\"MD5\")"},
		{"wildcard-import", "import java.security.*;", "MessageDigest.getInstance(\"MD5\")"},
		{"wrong-import", "import example.crypto.MessageDigest;", "MessageDigest.getInstance(\"MD5\")"},
		{"duplicate-import", "import java.security.MessageDigest; import example.crypto.MessageDigest;", "MessageDigest.getInstance(\"MD5\")"},
		{"local-type", "import java.security.MessageDigest; class MessageDigest {}", "MessageDigest.getInstance(\"MD5\")"},
		{"qualified-root-shadow", "class S { Object java; }", "java.security.MessageDigest.getInstance(\"MD5\")"},
		{"wrong-qualified-path", "", "example.security.MessageDigest.getInstance(\"MD5\")"},
		{"comment-only", "import java.security.MessageDigest;", "/* MessageDigest.getInstance(\"MD5\") */"},
		{"string-only", "import java.security.MessageDigest;", "log(\"MessageDigest.getInstance('MD5')\")"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source := tc.prefix + "\nclass S { void f() { " + tc.call + "; } }"
			for mode, analyzer := range map[string]Analyzer{
				"selected": ForSource("S.java", []byte(source)),
				"lexical":  withJavaFactories(mustCStyleAnalyzer(t, ".java", source), []byte(source)),
			} {
				filter, ok := analyzer.(RuleFilter)
				if !ok {
					t.Fatalf("%s analyzer lacks rule filter", mode)
				}
				for _, rule := range []string{"java-hash-factory", "java-secret-key-factory"} {
					if filter.AllowsRule(2, rule) {
						t.Fatalf("%s admitted %s for %s", mode, rule, tc.name)
					}
				}
			}
		})
	}
}

func FuzzJavaFactoryFactsAreMinimal(f *testing.F) {
	f.Add([]byte("import javax.crypto.Mac;\nclass S { Object f() { return Mac.getInstance(secret); } }"))
	f.Add([]byte("class S { Object f() { return javax.crypto.KeyGenerator.getInstance(secret); } }"))
	f.Add([]byte("import javax.crypto.KeyGenerator; class S { void f() { KeyGenerator k=KeyGenerator.getInstance(\"AES\"); k.init(256); } }"))
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("S.java", source)
		filter, ok := a.(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(string(source), "\n")+1; line++ {
			for rule, want := range map[string]string{"java-mac-factory": "Mac.getInstance(<unresolved>); factory-observation", "java-key-generator-factory": "KeyGenerator.getInstance(<unresolved>); factory-observation"} {
				facts, _ := filter.RuleFacts(line, rule)
				for _, fact := range facts {
					if rule == "java-key-generator-factory" && javaKeyFactoryFactProfile.MatchString(fact) {
						continue
					}
					if fact != want {
						t.Fatal("non-minimal factory fact")
					}
				}
			}
		}
	})
}
