package detector

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

func TestGoCTRImmediateLocalUseAndConstructionStayDistinct(t *testing.T) {
	source := `package sample
import c "crypto/cipher"
func transform(block c.Block, iv, b []byte) {
  stream := c.NewCTR(block, iv)
  stream.XORKeyStream(b, b)
}
func construction(block c.Block, iv []byte) {
  stream := c.NewCTR(block, iv)
  _ = stream
}
func changed(block c.Block, iv, b []byte, replacement c.Stream) {
  stream := c.NewCTR(block, iv)
  stream = replacement
  stream.XORKeyStream(b, b)
}
func branch(block c.Block, iv, b []byte) {
  if len(b) > 0 {
    stream := c.NewCTR(block, iv)
    stream.XORKeyStream(b, b)
  }
}
`
	a := ForSource("sample.go", []byte(source))
	f := a.(RuleFilter)
	for _, tc := range []struct {
		line int
		role string
	}{
		{4, "ctr-stream-transform-source"},
		{8, "ctr-stream-construction-source"},
		{12, "ctr-stream-construction-source"},
		{18, "ctr-stream-transform-source"},
	} {
		facts, restricted := f.RuleFacts(tc.line, goCTRSourceRule)
		if !restricted || !f.AllowsRule(tc.line, goCTRSourceRule) || len(facts) != 1 || !strings.Contains(facts[0], "role="+tc.role) ||
			!cryptodb.GoSourceCallParameters(goCTRSourceRule, facts[0]).Valid || a.(RuleDetector).DetectorForRule(tc.line, goCTRSourceRule) != "go-ast-v6" {
			t.Fatalf("wrong CTR source role at line %d: %v", tc.line, facts)
		}
		if !strings.Contains(facts[0], "block=unknown; iv=unknown; direction=unknown") {
			t.Fatal("CTR source invented block, IV or direction")
		}
	}
	if f.AllowsRule(5, goCTRSourceRule) || f.AllowsRule(14, goCTRSourceRule) {
		t.Fatal("XORKeyStream alone became a second CTR observation")
	}
}

func TestGoCTRLookalikesAndShadowedCallsDoNotGainAuthority(t *testing.T) {
	source := `package sample
import (c "crypto/cipher"; fake "example.com/cipher")
func f(block c.Block, iv, b []byte) {
  fake.NewCTR(block, iv)
  factory := c.NewCTR
  factory(block, iv)
  c.NewCTR(block)
  // c.NewCTR(block, iv)
  _ = "c.NewCTR(block, iv)"
  c := struct{NewCTR func(c.Block, []byte) c.Stream}{}
  c.NewCTR(block, iv)
}
`
	a := ForSource("sample.go", []byte(source))
	f := a.(RuleFilter)
	for line := 1; line <= strings.Count(source, "\n"); line++ {
		if f.AllowsRule(line, goCTRSourceRule) {
			t.Fatalf("unowned or invalid CTR call admitted at line %d", line)
		}
	}
}

func TestGoCTRSameLineAndOpaqueArguments(t *testing.T) {
	source := `package sample
import (c "crypto/cipher"; "fmt")
func f(block c.Block, iv, b []byte) { x := c.NewCTR(block, []byte("IV_CANARY")); x.XORKeyStream(b, []byte("DATA_CANARY")); _ = c.NewCTR(block, iv); fmt.Println(c.NewCTR(block, iv)) }
`
	a := ForSource("sample.go", []byte(source))
	facts, _ := a.(RuleFilter).RuleFacts(3, goCTRSourceRule)
	if len(facts) != 3 || !strings.Contains(facts[0], "role=ctr-stream-transform-source") ||
		!strings.Contains(facts[1], "role=ctr-stream-construction-source") || !strings.Contains(facts[2], "role=ctr-stream-construction-source") {
		t.Fatalf("same-line CTR calls collapsed or mislinked: %v", facts)
	}
	line := a.Analyze(3, source)
	if strings.Contains(strings.Join(line.Facts, " ")+line.Searchable, "IV_CANARY") || strings.Contains(strings.Join(line.Facts, " ")+line.Searchable, "DATA_CANARY") {
		t.Fatal("CTR arguments or enclosing call leaked into facts")
	}
}

func TestGoCTRSourceBudgetClosesCoverage(t *testing.T) {
	source := "package sample\nimport c \"crypto/cipher\"\nfunc f(b c.Block, iv []byte) {" + strings.Repeat("c.NewCTR(b,iv);", 1025) + "}\n"
	a := ForSource("sample.go", []byte(source))
	if !a.(AnalysisBudget).BudgetExceeded() {
		t.Fatal("CTR observation overflow did not fail semantic coverage")
	}
	facts, _ := a.(RuleFilter).RuleFacts(3, goCTRSourceRule)
	if len(facts) != 1024 {
		t.Fatalf("CTR source fact budget changed: %d", len(facts))
	}
}

func FuzzGoCTRSourceFactsAreClosed(f *testing.F) {
	for _, seed := range []string{`c.NewCTR(block, iv)`, `c.NewCTR(block, []byte("IV_CANARY"))`, `fake.NewCTR(block, iv)`, `c.NewCTR(`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 2048 {
			return
		}
		source := "package sample\nimport c \"crypto/cipher\"\nfunc f(block c.Block, iv []byte) {" + body + "}\n"
		a := ForSource("source.go", []byte(source))
		filter, ok := a.(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(source, "\n"); line++ {
			facts, _ := filter.RuleFacts(line, goCTRSourceRule)
			for _, fact := range facts {
				if !cryptodb.GoSourceCallParameters(goCTRSourceRule, fact).Valid || strings.Contains(fact, "IV_CANARY") || len(fact) > 180 {
					t.Fatal("target-controlled CTR argument entered source fact")
				}
			}
		}
	})
}
