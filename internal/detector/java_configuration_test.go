package detector

import (
	"strconv"
	"strings"
	"testing"
)

func TestJavaFactoryLocalConfiguration(t *testing.T) {
	cases := []struct {
		name, fields, body, algorithm string
		bits                          int
	}{
		{"literal", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(256); return k.generateKey();`, "AES", 256},
		{"unresolved-algorithm", "", `KeyGenerator k=KeyGenerator.getInstance(dynamic); k.init(512); return k.generateKey();`, "", 512},
		{"constant", `static final String ALG="HmacSHA256"; static final int BITS=256;`, `KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(BITS); return k.generateKey();`, "HmacSHA256", 256},
		{"local-constant", "", `final String ALG="AES"; final int BITS=128; KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(BITS); return k.generateKey();`, "AES", 128},
		{"zero-wrapper", `private static String alg(){return "AES";} private static int bits(){return 256;}`, `KeyGenerator k=KeyGenerator.getInstance(alg()); k.init(bits()); return k.generateKey();`, "AES", 256},
		{"identity-wrapper", `private static String alg(final String x){return x;} private static int bits(int x){return x;}`, `KeyGenerator k=KeyGenerator.getInstance(alg("AES")); k.init(bits(256)); return k.generateKey();`, "AES", 256},
		{"fq-type", "", `javax.crypto.KeyGenerator k=javax.crypto.KeyGenerator.getInstance("AES"); k.init(256); return k.generateKey();`, "AES", 256},
		{"mutable", "", `String ALG="AES"; int BITS=256; KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(BITS); return k.generateKey();`, "", 0},
		{"constant-write", "", `final String ALG="AES"; ALG="DES"; KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(256); return k.generateKey();`, "", 256},
		{"compound-write", "", `final int BITS=256; BITS*=2; KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(BITS); return k.generateKey();`, "AES", 0},
		{"shift-write", "", `final int BITS=256; BITS<<=1; KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(BITS); return k.generateKey();`, "AES", 0},
		{"compact-constant-shadow", `static final String ALG="AES";`, `Object first,ALG; KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(256); return k.generateKey();`, "", 256},
		{"formal-shadow", `static final String ALG="AES";`, `KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(256); return k.generateKey();`, "", 256},
		{"receiver-write", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k=other; k.init(256); return k.generateKey();`, "AES", 0},
		{"receiver-alias", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); Object alias=k; k.init(256); return k.generateKey();`, "AES", 0},
		{"receiver-escape", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); consume(k); k.init(256); return k.generateKey();`, "AES", 0},
		{"computed", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(macLengthInBytes*8); return k.generateKey();`, "AES", 0},
		{"digest-not-bits", "", `KeyGenerator k=KeyGenerator.getInstance("HmacSHA512"); return k.generateKey();`, "HmacSHA512", 0},
		{"conditional", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); if(flag) k.init(256); return k.generateKey();`, "AES", 0},
		{"conditional-block", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); if(flag){k.init(256);} return k.generateKey();`, "AES", 0},
		{"generation-first", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.generateKey(); k.init(256); return k.generateKey();`, "AES", 0},
		{"duplicate-init", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(128); k.init(256); return k.generateKey();`, "AES", 0},
		{"shadow", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); {Object k=other;} k.init(256); return k.generateKey();`, "AES", 0},
		{"public-wrapper", `public static int bits(){return 256;}`, `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(bits()); return k.generateKey();`, "AES", 0},
		{"side-effect-wrapper", `private static int bits(){audit(); return 256;}`, `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(bits()); return k.generateKey();`, "AES", 0},
		{"overloaded-wrapper", `private static int bits(){return 256;} private static int bits(int x){return x;}`, `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(bits()); return k.generateKey();`, "AES", 0},
		{"ill-typed-constant", `static final String BITS=256; static final int ALG="AES";`, `KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(BITS); return k.generateKey();`, "", 0},
		{"ill-typed-wrapper", `private static String bits(){return 256;} private static int alg(){return "AES";}`, `KeyGenerator k=KeyGenerator.getInstance(alg()); k.init(bits()); return k.generateKey();`, "", 0},
		{"cycle", `private static int bits(){return bits();}`, `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(bits()); return k.generateKey();`, "AES", 0},
		{"numeric-limits", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(65537); return k.generateKey();`, "AES", 0},
		{"negative", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(-256); return k.generateKey();`, "AES", 0},
		{"zero", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(0); return k.generateKey();`, "AES", 0},
		{"octal-is-not-decimal", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(0512); return k.generateKey();`, "AES", 0},
		{"shadowed-string", `class String {} static final String ALG="AES";`, `KeyGenerator k=KeyGenerator.getInstance(ALG); k.init(256); return k.generateKey();`, "", 256},
		{"multi-argument-init", "", `KeyGenerator k=KeyGenerator.getInstance("AES"); k.init(256,random); return k.generateKey();`, "AES", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			param := ""
			if tc.name == "formal-shadow" {
				param = "String ALG"
			}
			source := "import javax.crypto.KeyGenerator;\nclass S { " + tc.fields + " Object f(" + param + "){" + tc.body + "} }"
			for mode, a := range map[string]Analyzer{"selected": ForSource("S.java", []byte(source)), "lexical": withJavaFactories(mustCStyleAnalyzer(t, ".java", source), []byte(source))} {
				facts, _ := a.(RuleFilter).RuleFacts(2, "java-key-generator-factory")
				want := "KeyGenerator.getInstance(<unresolved>); factory-observation"
				if tc.algorithm != "" {
					want = "KeyGenerator.getInstance(<configured>); factory-observation"
					want += "; configured-algorithm=" + tc.algorithm
				}
				if tc.bits > 0 {
					want += "; configured-key-size-bits=" + javaTypedConfigInt(tc.bits)
				}
				if len(facts) != 1 || facts[0] != want {
					t.Fatalf("%s facts=%v want=%s", mode, facts, want)
				}
			}
		})
	}
}

func TestJavaMACConstantAndPureWrapper(t *testing.T) {
	for _, expr := range []string{"ALG", "select()", "identity(ALG)"} {
		source := `import javax.crypto.Mac;
class S {
static final String ALG="HmacSHA256";
private static String select(){return ALG;}
private static String identity(String value){return value;}
Object f(){return Mac.getInstance(` + expr + `);}
}`
		for _, a := range []Analyzer{ForSource("S.java", []byte(source)), withJavaFactories(mustCStyleAnalyzer(t, ".java", source), []byte(source))} {
			facts, _ := a.(RuleFilter).RuleFacts(6, "hmac")
			if len(facts) != 1 || facts[0] != `Mac.getInstance("HmacSHA256"); factory-observation; parameter-provenance=bounded-java-configuration-v1` || a.Analyze(6, "").Confidence != "MEDIUM" {
				t.Fatalf("lost bounded HMAC selector: %v", facts)
			}
		}
	}
}

func TestJavaTextBlocksCannotForgeFactoriesImportsOrConstants(t *testing.T) {
	source := `import javax.crypto.KeyGenerator;
class S {
String notes="""
"
import javax.crypto.Mac;
static final String ALG="HmacMD5";
Mac.getInstance(ALG);
java.security.KeyPairGenerator.getInstance("RSA");
"
""";
Object f(){return KeyGenerator.getInstance(ALG);}
}`
	for _, a := range []Analyzer{ForSource("S.java", []byte(source)), withJavaFactories(mustCStyleAnalyzer(t, ".java", source), []byte(source))} {
		for line := 3; line <= 10; line++ {
			if a.Analyze(line, "").Searchable != "" {
				t.Fatalf("text block became executable: %+v", a.Analyze(line, ""))
			}
		}
		facts, _ := a.(RuleFilter).RuleFacts(11, "java-key-generator-factory")
		if len(facts) != 1 || facts[0] != "KeyGenerator.getInstance(<unresolved>); factory-observation" {
			t.Fatal("text block granted algorithm authority")
		}
	}
}

func TestJavaConfigurationBudgetClosesCoverage(t *testing.T) {
	sources := []string{"class S {" + strings.Repeat(";", 65536) + "Object f(){return javax.crypto.Mac.getInstance(x);} }", "class S {"}
	for i := 0; i < 65; i++ {
		sources[1] += "void f" + javaTypedConfigInt(i) + "(){}"
	}
	sources[1] += "Object mac(){return javax.crypto.Mac.getInstance(x);} }"
	for _, source := range sources {
		if !UnverifiedPatternFallback(ForSource("S.java", []byte(source))) {
			t.Fatal("token/method budget did not fail file coverage")
		}
	}
}

func TestJavaConfigurationBudgetsDoNotLowerUnrelatedRSACoverage(t *testing.T) {
	source := "import java.security.KeyPairGenerator;\nclass S {"
	for i := 0; i < 65; i++ {
		source += "void f" + strconv.Itoa(i) + "(){}"
	}
	source += "Object rsa(){return KeyPairGenerator.getInstance(\"RSA\");} }"
	a := ForSource("S.java", []byte(source))
	if UnverifiedPatternFallback(a) || !strings.Contains(a.Analyze(2, "").Searchable, `KeyPairGenerator.getInstance("RSA")`) {
		t.Fatal("unrelated Java source received a configuration-only budget failure")
	}
}

func javaTypedConfigInt(n int) string { return strconv.Itoa(n) }
