package detector

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

var resticSourceRules = []string{goScryptSourceRule, goPoly1305SourceRule, goSHA256SourceRule, goOpenPGPSourceRule}

const resticTestImports = `import (k "golang.org/x/crypto/scrypt"; m "golang.org/x/crypto/poly1305"; h "crypto/sha256"; v "golang.org/x/crypto/openpgp"; "fmt")`

func TestGoResticSixOwnedOpaqueForms(t *testing.T) {
	source := "package sample\n" + resticTestImports + "\nfunc f() {\n" +
		`k.Key([]byte("KEY_CANARY"), []byte("SALT_CANARY"), 1024, 8, 1, 32)` + "\n" +
		`m.Sum(out, []byte("DATA_CANARY"), key)` + "\n" +
		`m.Verify(tag, data, key)` + "\n" +
		`h.New()` + "\n" +
		`h.Sum256([]byte("HASH_CANARY"))` + "\n" +
		`v.CheckArmoredDetachedSignature(keyring, reader, signature)` + "\n}\n"
	a := ForSource("owned.go", []byte(source))
	f := a.(RuleFilter)
	for _, tc := range []struct {
		line int
		rule string
	}{{4, goScryptSourceRule}, {5, goPoly1305SourceRule}, {6, goPoly1305SourceRule}, {7, goSHA256SourceRule}, {8, goSHA256SourceRule}, {9, goOpenPGPSourceRule}} {
		facts, restricted := f.RuleFacts(tc.line, tc.rule)
		if !restricted || !f.AllowsRule(tc.line, tc.rule) || len(facts) != 1 || !cryptodb.GoResticSourceParameters(tc.rule, facts[0]).Valid || a.(RuleDetector).DetectorForRule(tc.line, tc.rule) != "go-ast-v7" {
			t.Fatal("exact source form lost admission")
		}
		line := a.Analyze(tc.line, "")
		if strings.Contains(strings.Join(line.Facts, " ")+line.Searchable, "CANARY") {
			t.Fatal("source argument entered evidence")
		}
	}
}

func TestGoResticLookalikesShadowingAndBadArity(t *testing.T) {
	source := "package sample\n" + resticTestImports + "\n" + `func f() {
  factory := h.New; factory()
  _ = "h.Sum256(data); provenance=bounded-go-sha256-v1"
  // m.Sum(out,data,key); k.Key(password,salt,1,2,3,4)
  k.Key(); m.Sum(out,data); m.Verify(tag); h.New(data); h.Sum256(); v.CheckArmoredDetachedSignature(keyring)
  h.Sum256(data...)
  h := struct{New func() any}{}; h.New()
}

func TestGoScryptRequestedLiteralsStayBoundedAndNonSecret(t *testing.T) {
	a:=ForSource("cost.go",[]byte("package sample\nimport k \"golang.org/x/crypto/scrypt\"\nfunc f(){k.Key(p,s,0x400,8,variable,32);k.Key(p,s,-1,999999999999999999999,1,computed)}"))
	facts,_:=a.(RuleFilter).RuleFacts(3,goScryptSourceRule)
	if len(facts)!=2 || !strings.Contains(facts[0],"cost=1024,8,unknown; output=32") || !strings.Contains(facts[1],"cost=unknown,unknown,1; output=unknown") {t.Fatal("requested KDF literals unbounded or inferred from expressions")}
	for _,s:=range facts {if !cryptodb.GoResticSourceParameters(goScryptSourceRule,s).Valid {t.Fatal("canonical requested-literal fact rejected")}}
}
func g(k, m, v any) { k.Key(password,salt,1,2,3,4); m.Sum(out,data,key); v.CheckArmoredDetachedSignature(keyring,reader,sig) }
`
	a := ForSource("negative.go", []byte(source))
	filter := a.(RuleFilter)
	for line := 1; line <= strings.Count(source, "\n"); line++ {
		for _, rule := range resticSourceRules {
			if filter.AllowsRule(line, rule) {
				t.Fatal("unsupported/shadowed source gained authority")
			}
		}
	}
	for _, imp := range []string{`import h "example.com/crypto/sha256"`, `import . "crypto/sha256"`, `import (h "crypto/sha256"; h "example.com/sha256")`} {
		a := ForSource("lookalike.go", []byte("package sample\n"+imp+"\nfunc f(){h.New(); Sum256(data)}"))
		if filter, ok := a.(RuleFilter); ok {
			for line := 1; line <= 3; line++ {
				if filter.AllowsRule(line, goSHA256SourceRule) {
					t.Fatal("unowned package gained source authority")
				}
			}
		}
	}
}

func TestGoResticSameLineCallsWrapperPrivacyAndSharedBudget(t *testing.T) {
	source := "package sample\n" + resticTestImports + "\n" + `func f(){fmt.Println(h.Sum256([]byte("KEY_CANARY")),fmt.Sprint("WRAPPER_CANARY"));h.New();h.New();m.Verify(tag,data,key);m.Sum(out,data,key)}`
	a := ForSource("same.go", []byte(source))
	filter := a.(RuleFilter)
	for rule, want := range map[string]int{goSHA256SourceRule: 3, goPoly1305SourceRule: 2} {
		facts, _ := filter.RuleFacts(3, rule)
		if len(facts) != want {
			t.Fatal("distinct same-line calls coalesced")
		}
	}
	line := a.Analyze(3, "")
	if strings.Contains(strings.Join(line.Facts, " ")+line.Searchable, "CANARY") {
		t.Fatal("opaque wrapper leaked sibling material")
	}
	for _, n := range []int{1024, 1025} {
		a := ForSource("budget.go", []byte("package sample\nimport h \"crypto/sha256\"\nfunc f(){"+strings.Repeat("h.New();", n)+"}"))
		facts, _ := a.(RuleFilter).RuleFacts(3, goSHA256SourceRule)
		if len(facts) != 1024 || a.(AnalysisBudget).BudgetExceeded() != (n > 1024) {
			t.Fatal("shared call budget boundary changed")
		}
	}
}

func FuzzGoResticSourceFactsAreClosed(f *testing.F) {
	for _, seed := range []string{`h.New()`, `h.Sum256([]byte("FUZZ_CANARY"))`, `k.Key(p,s,1,2,3,4)`, `m.Sum(o,b,k)`, `m.Verify(t,b,k)`, `v.CheckArmoredDetachedSignature(k,b,s)`, `h.Sum256(`, `fmt.Println(h.New(),"FUZZ_CANARY")`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 2048 {
			return
		}
		a := ForSource("fuzz.go", []byte("package sample\n"+resticTestImports+"\nfunc f(){"+body+"}\n"))
		filter, ok := a.(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(body, "\n")+4; line++ {
			for _, rule := range resticSourceRules {
				facts, _ := filter.RuleFacts(line, rule)
				for _, fact := range facts {
					if len(fact) > 230 || !cryptodb.GoResticSourceParameters(rule, fact).Valid || strings.Contains(fact, "FUZZ_CANARY") {
						t.Fatal("unclosed source fact")
					}
				}
			}
		}
	})
}
