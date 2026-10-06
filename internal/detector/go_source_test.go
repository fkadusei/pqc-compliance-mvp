package detector

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

func TestGoDirectRandomAndComparisonSourcesAreExactAndOpaque(t *testing.T) {
	source := `package sample
import (
  crand "crypto/rand"
  io2 "io"
  subtle2 "crypto/subtle"
)
func f(b, expected, actual []byte) {
  crand.Read(b)
  io2.ReadFull(crand.Reader, b)
  crand.Reader.Read(b)
  subtle2.ConstantTimeCompare(expected, actual)
}
`
	a := ForSource("sample.go", []byte(source))
	filter, ok := a.(RuleFilter)
	if !ok {
		t.Fatal("Go source rule admission unavailable")
	}
	versioned := a.(RuleDetector)
	for _, tc := range []struct {
		line int
		rule string
		api  string
	}{
		{8, goRandomReadRule, "crypto/rand.Read(<opaque>)"},
		{9, goRandomReadRule, "io.ReadFull(crypto/rand.Reader,<opaque>)"},
		{10, goRandomReadRule, "crypto/rand.Reader.Read(<opaque>)"},
		{11, goConstantTimeCompareRule, "crypto/subtle.ConstantTimeCompare(<opaque>)"},
	} {
		facts, restricted := filter.RuleFacts(tc.line, tc.rule)
		if !restricted || !filter.AllowsRule(tc.line, tc.rule) || len(facts) != 1 || !strings.Contains(facts[0], tc.api) ||
			versioned.DetectorForRule(tc.line, tc.rule) != "go-ast-v5" || a.Analyze(tc.line, "").Detector != "go-ast-v4" {
			t.Fatalf("unattributed Go source call at line %d: %v", tc.line, facts)
		}
		if strings.Contains(strings.Join(facts, " "), "expected") || strings.Contains(strings.Join(facts, " "), "actual") {
			t.Fatal("comparison argument leaked into facts")
		}
	}
}

func TestGoRandomAndComparisonLookalikesDoNotGainAuthority(t *testing.T) {
	source := `package sample
import (
  crand "crypto/rand"
  mrand "math/rand"
  io2 "io"
  subtle2 "crypto/subtle"
  fake "example.com/crypto/rand"
)
func f(b []byte) {
  _ = mrand.Int63()
  fake.Read(b)
  local := crand.Read
  local(b)
  crand.Read()
  io2.ReadFull(mrand.Reader, b)
  subtle2.ConstantTimeCompare(b)
  // crand.Read(b); subtle2.ConstantTimeCompare(b, b)
  _ = "io2.ReadFull(crand.Reader, b)"
}
func g(b []byte) {
  crand := struct{ Read func([]byte) }{}
  crand.Read(b)
  subtle2 := struct{ ConstantTimeCompare func([]byte, []byte) }{}
  subtle2.ConstantTimeCompare(b, b)
  io2 := struct{ ReadFull func(any, []byte) }{}
  io2.ReadFull(nil, b)
}
`
	a := ForSource("sample.go", []byte(source))
	f := a.(RuleFilter)
	for line := 1; line <= strings.Count(source, "\n"); line++ {
		if f.AllowsRule(line, goRandomReadRule) || f.AllowsRule(line, goConstantTimeCompareRule) {
			t.Fatalf("lookalike admitted on line %d", line)
		}
	}
}

func TestGoSourceSameLineIdentityAndEnclosingPrivacy(t *testing.T) {
	source := `package sample
import (r "crypto/rand"; s "crypto/subtle"; "fmt")
func f(b []byte) { fmt.Println(r.Read([]byte("KEY_CANARY")), fmt.Sprint("SECRET_CANARY")); r.Read(b); s.ConstantTimeCompare(b, b); s.ConstantTimeCompare(b, b) }
`
	a := ForSource("sample.go", []byte(source))
	f := a.(RuleFilter)
	random, _ := f.RuleFacts(3, goRandomReadRule)
	compare, _ := f.RuleFacts(3, goConstantTimeCompareRule)
	if len(random) != 2 || len(compare) != 2 || !f.AllowsRule(3, goRandomReadRule) || !f.AllowsRule(3, goConstantTimeCompareRule) {
		t.Fatalf("same-line calls collapsed: random=%d compare=%d", len(random), len(compare))
	}
	line := a.Analyze(3, source)
	if strings.Contains(strings.Join(line.Facts, " ")+line.Searchable, "KEY_CANARY") || strings.Contains(strings.Join(line.Facts, " ")+line.Searchable, "SECRET_CANARY") {
		t.Fatal("opaque source or enclosing wrapper leaked an argument")
	}
}

func TestGoSourceObservationBudgetClosesCoverage(t *testing.T) {
	source := "package sample\nimport r \"crypto/rand\"\nfunc f(b []byte) {" + strings.Repeat("r.Read(b);", 1025) + "}\n"
	a := ForSource("sample.go", []byte(source))
	if !a.(AnalysisBudget).BudgetExceeded() {
		t.Fatal("over-budget Go source observations did not close coverage")
	}
	facts, _ := a.(RuleFilter).RuleFacts(3, goRandomReadRule)
	if len(facts) != 1024 {
		t.Fatalf("unbounded source facts: %d", len(facts))
	}
}

func FuzzGoSourceFactsAreClosed(f *testing.F) {
	for _, seed := range []string{
		`r.Read(b)`, `io2.ReadFull(r.Reader, b)`, `s.ConstantTimeCompare(b, b)`,
		`r.Read([]byte("KEY_CANARY"))`, `fake.Read(b)`, `r.Read(`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 2048 {
			return
		}
		source := "package sample\nimport (r \"crypto/rand\"; s \"crypto/subtle\"; io2 \"io\")\nfunc f(b []byte) {" + body + "}\n"
		a := ForSource("source.go", []byte(source))
		filter, ok := a.(RuleFilter)
		if !ok {
			return // Malformed source has no authority for these rules.
		}
		for line := 1; line <= strings.Count(source, "\n"); line++ {
			for _, rule := range []string{goRandomReadRule, goConstantTimeCompareRule} {
				facts, _ := filter.RuleFacts(line, rule)
				for _, fact := range facts {
					if !cryptodb.GoSourceCallParameters(rule, fact).Valid || strings.Contains(fact, "KEY_CANARY") || len(fact) > 180 {
						t.Fatal("target-controlled Go argument entered a source fact")
					}
				}
			}
		}
	})
}
