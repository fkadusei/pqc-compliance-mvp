package detector

import (
	"github.com/example/pqcscan/internal/cryptodb"
	"strings"
	"testing"
)

func collectJWTFacts(a Analyzer, source string) []string {
	filter, ok := a.(RuleFilter)
	if !ok {
		return nil
	}
	var facts []string
	for i := 1; i <= strings.Count(source, "\n")+1; i++ {
		row, _ := filter.RuleFacts(i, cryptodb.JavaScriptJWTRule)
		facts = append(facts, row...)
	}
	return facts
}

func TestJavaScriptJWTExactBindingsAndClosure(t *testing.T) {
	cases := []struct {
		name, source string
		want         int
	}{
		{"commonjs", `const jwt=require('jsonwebtoken'); jwt.sign(p,k,{algorithm:'RS256'});`, 1},
		{"default", `import issuer from 'jsonwebtoken'; issuer.sign(p,k,{algorithm:'HS512'});`, 1},
		{"namespace", `import * as signatures from 'jws'; signatures.verify(t,'ES384',k);`, 1},
		{"named", `import {sign as issue} from 'jws'; issue({header:{alg:'HS256'},secret:k});`, 1},
		{"destructured", `const {verify:check}=require('jws'); check(t,'RS512',k);`, 1},
		{"no-binding", `jws.sign({header:{alg:'RS256'},secret:k});`, 0},
		{"wrong-package", `const jwt=require('other'); jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"wrong-root", `const jsonwebtoken={sign(){}}; jsonwebtoken.sign(p,k,{algorithm:'RS256'});`, 0},
		{"duplicate", `const jwt=require('jsonwebtoken'); const jwt=require('other'); jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"conditional", `if(flag){const jwt=require('jsonwebtoken');jwt.sign(p,k,{algorithm:'RS256'});}`, 0},
		{"mutation", `let jwt=require('jsonwebtoken'); jwt=other; jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"member-mutation", `const jwt=require('jsonwebtoken'); jwt.sign+=other; jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"parameter-shadow", `const jwt=require('jsonwebtoken');function f(jwt){jwt.sign(p,k,{algorithm:'RS256'});}`, 0},
		{"arrow-shadow", `const jwt=require('jsonwebtoken');const f=jwt=>jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"catch-shadow", `const jwt=require('jsonwebtoken');try{}catch(jwt){jwt.sign(p,k,{algorithm:'RS256'});}`, 0},
		{"escape", `const jwt=require('jsonwebtoken');mutate(jwt);jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"require-shadow", `function require(s){return mock;}const jwt=require('jsonwebtoken');jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"eval", `const jwt=require('jsonwebtoken');eval(code);jwt.sign(p,k,{algorithm:'RS256'});`, 0},
		{"comment-string", `const jwt=require('jsonwebtoken');/*jwt.sign(p,k,{algorithm:'RS256'});*/const note="jwt.sign(p,k,{algorithm:'RS256'});";`, 0},
		{"regex", `const jwt=require('jsonwebtoken');const note=/jwt.sign(p,k,RS256)/;`, 0},
		{"decode-only", `const jwt=require('jsonwebtoken');jwt.decode(token);`, 0},
		{"before-declaration", `jwt.sign(p,k,{algorithm:'RS256'});const jwt=require('jsonwebtoken');`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := ForSource("F.js", []byte(tc.source))
			facts := collectJWTFacts(a, tc.source)
			if len(facts) != tc.want {
				t.Fatalf("facts=%v want=%d", facts, tc.want)
			}
			for _, fact := range facts {
				if !cryptodb.JWTSourceParameters([]string{fact}).Valid {
					t.Fatal("profile not closed")
				}
			}
		})
	}
}

func TestJavaScriptJWTResourceAndUnsupportedCoverage(t *testing.T) {
	for name, source := range map[string]string{
		"calls":              `const jwt=require('jsonwebtoken');` + strings.Repeat(`jwt.sign(p,k);`, 1025),
		"span":               `const jwt=require('jsonwebtoken');jwt.sign(` + strings.Repeat("x", 16*1024) + `,k);`,
		"depth":              `const jwt=require('jsonwebtoken');` + strings.Repeat("(", 257) + strings.Repeat(")", 257) + `;`,
		"unicode-shadow":     `const jwt=require('jsonwebtoken');function f(j\u0077t){jwt.sign(p,k);}`,
		"template-execution": "const jwt=require('jsonwebtoken');const value=`${jwt.sign(p,k,{algorithm:'RS256'})}`;",
		"unterminated":       `const jwt=require('jsonwebtoken');jwt.sign(p,k`,
	} {
		t.Run(name, func(t *testing.T) {
			a := ForSource("F.js", []byte(source))
			b, ok := a.(AnalysisBudget)
			if !ok || !b.BudgetExceeded() || len(collectJWTFacts(a, source)) != 0 {
				t.Fatal("unsupported or overflowing JWT analysis claimed complete evidence")
			}
		})
	}
}

func TestJavaScriptJWTSelectorsCannotBeLaundered(t *testing.T) {
	for _, call := range []string{
		`jwt.verify(t,k,{algorithms:['RS256']});`,
		`jwt.sign(p,k,{algorithm:'RS256',header:dynamic});`,
		`jwt.sign(p,k,{algorithm:'RS256',header:{get alg(){return 'RS256'}}});`,
		`jwt.sign(p,k,{algorithm:'RS256',header:{['alg']:'RS256'}});`,
		`jwt.sign(p,k,{algorithm:'RS256',header:{...other}});`,
		`jwt.sign(p,k,{algorithm:'RS256',header:{alg:'UNKNOWN_SELECTOR_CANARY'}});`,
		`jwt.sign(p,k,{algorithm:'RS256',algorithm:'HS256'});`,
		`jwt.sign(p,k,{algorithm:'rs256'});`,
		`jwt.sign(p,k,{algorithm:'RS'+'256'});`,
		`jws.verify(t,chosen,k);`,
		`jws.sign({header:{alg:'RS256'},...other});`,
	} {
		source := `const jwt=require('jsonwebtoken');const jws=require('jws');` + call
		facts := collectJWTFacts(ForSource("S.js", []byte(source)), source)
		if len(facts) != 1 {
			t.Fatalf("expected one bounded source observation: %s", call)
		}
		p := cryptodb.JWTSourceParameters(facts)
		if !p.Valid || p.Selector != "" || p.Digest != "" || p.Padding != "" || p.QuantumRisk || strings.Contains(facts[0], "CANARY") {
			t.Fatalf("selector laundering: %s -> %+v", call, p)
		}
	}
}

func FuzzJavaScriptJWTFactsAreClosed(f *testing.F) {
	f.Add([]byte(`const jwt=require('jsonwebtoken');jwt.sign(p,k,{algorithm:'RS256'});`))
	f.Add([]byte(`const jws=require('jws');jws.verify(token,'none',key);`))
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("F.js", source)
		for _, fact := range collectJWTFacts(a, string(source)) {
			p := cryptodb.JWTSourceParameters([]string{fact})
			if !p.Valid || len(fact) > 200 {
				t.Fatal("JWT facts escaped closed vocabulary")
			}
		}
	})
}
