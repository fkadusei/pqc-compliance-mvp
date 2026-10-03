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
