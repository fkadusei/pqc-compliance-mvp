package detector

import (
	"bytes"
	"context"
	"strings"

	"github.com/example/pqcscan/internal/cryptodb"
)

// JWTSource admission is shared by native and lexical parsers. Arguments are
// masked before either parser can print a call or enclosing expression.
type jsJWTAnalyzer struct {
	base   Analyzer
	facts  map[int][]string
	failed bool
}

func withJavaScriptJWT(path string, source []byte) Analyzer {
	if !bytes.Contains(source, []byte("jsonwebtoken")) && !bytes.Contains(source, []byte("jws")) {
		return forSourceBase(path, source)
	}
	if bytes.Contains(source, []byte(`\u`)) {
		return &jsJWTAnalyzer{failed: true}
	}
	tokens, err := tokenizeJSModule(context.Background(), source)
	if err != nil {
		return &jsJWTAnalyzer{failed: true}
	}
	m := parseJSModule(tokens)
	if m == nil {
		return &jsJWTAnalyzer{failed: true}
	}
	for _, t := range tokens {
		if t.kind == 'p' && len(t.text) > 0 && t.text[0] >= 128 {
			return &jsJWTAnalyzer{failed: true}
		}
	}
	candidates := map[string]jsBinding{}
	for name, b := range m.declaredBindings {
		if b.spec == "jws" || b.spec == "jsonwebtoken" {
			candidates[name] = b
		}
	}
	if len(candidates) == 0 {
		return forSourceBase(path, source)
	}
	trusted := map[string]jsBinding{}
	for name, b := range m.bindings {
		if (b.spec == "jws" || b.spec == "jsonwebtoken") && jwtSafeBinding(m, name, b) {
			trusted[name] = b
		}
	}
	masked := append([]byte(nil), source...)
	facts := map[int][]string{}
	count := 0
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t.kind == 's' && source[t.offset] == '`' && bytes.Contains(source[t.offset:t.end], []byte("${")) {
			for name := range candidates {
				if bytes.Contains(source[t.offset:t.end], []byte(name+".")) {
					return &jsJWTAnalyzer{failed: true}
				}
			}
		}
		if t.kind != 'i' || i > 0 && tokens[i-1].text == "." {
			continue
		}
		candidate, ok := candidates[t.text]
		if !ok {
			continue
		}
		api, open := candidate.member, i+1
		if api == "" {
			if i+3 >= len(tokens) || tokens[i+1].text != "." || tokens[i+2].kind != 'i' {
				continue
			}
			api, open = tokens[i+2].text, i+3
		}
		if !jwtAPIMethod(candidate.spec, api) || open >= len(tokens) || tokens[open].text != "(" || tokens[open].pair < 0 {
			continue
		}
		close := tokens[open].pair
		count++
		if count > 1024 || tokens[close].end-t.offset > 16*1024 {
			return &jsJWTAnalyzer{failed: true}
		}
		blankCStyleRange(masked, tokens[open].end, tokens[close].offset)
		b, owned := trusted[t.text]
		owned = owned && b.spec == candidate.spec && i > b.declaration
		if owned && api != "decode" && api != "isValid" {
			role, selector := jwtCallRequest(tokens, open, close, candidate.spec, api)
			fact := candidate.spec + "." + api + "(<opaque>); role=" + role + "; selector=" + selector + "; provenance=bounded-javascript-jwt-v1"
			facts[t.line] = append(facts[t.line], fact)
		}
		i = close // Nested key/payload/token expressions have no collector authority.
	}
	return &jsJWTAnalyzer{base: forSourceBase(path, masked), facts: facts}
}

func jwtAPIMethod(library, api string) bool {
	switch api {
	case "sign", "verify", "decode":
		return true
	case "createSign", "createVerify", "isValid":
		return library == "jws"
	}
	return false
}

func jwtSafeBinding(m *jsModule, name string, b jsBinding) bool {
	for i, t := range m.tokens {
		if (t.text == "eval" || t.text == "with") && i+1 < len(m.tokens) && m.tokens[i+1].text == "(" {
			return false
		}
		if t.kind != 'i' || t.text != name || i == b.declaration || i > 0 && m.tokens[i-1].text == "." {
			continue
		}
		open := i + 1
		if b.member == "" {
			if i+3 >= len(m.tokens) || m.tokens[i+1].text != "." || !jwtAPIMethod(b.spec, m.tokens[i+2].text) {
				return false
			}
			open = i + 3
		}
		if open >= len(m.tokens) || m.tokens[open].text != "(" || m.tokens[open].pair < 0 {
			return false
		}
	}
	return true
}

type jwtRange struct{ start, end int }

func jwtArguments(tokens []jsToken, open, close int) ([]jwtRange, bool) {
	if close == open+1 {
		return nil, true
	}
	start := open + 1
	var out []jwtRange
	for i := start; i < close; i++ {
		if tokens[i].text == "..." || tokens[i].text == "." && i+2 < close && tokens[i+1].text == "." && tokens[i+2].text == "." {
			return nil, false
		}
		if tokens[i].pair > i {
			i = tokens[i].pair
			continue
		}
		if tokens[i].text == "," {
			if i == start {
				return nil, false
			}
			out = append(out, jwtRange{start, i})
			start = i + 1
		}
	}
	if start < close {
		out = append(out, jwtRange{start, close})
	}
	return out, len(out) <= 4
}

func jwtObject(tokens []jsToken, r jwtRange) (map[string]jwtRange, bool) {
	if r.end-r.start < 2 || tokens[r.start].text != "{" || tokens[r.start].pair != r.end-1 {
		return nil, false
	}
	fields := map[string]jwtRange{}
	for i := r.start + 1; i < r.end-1; {
		key := tokens[i]
		if key.kind != 'i' && key.kind != 's' || key.text == "" || len(fields) >= 64 {
			return nil, false
		}
		if _, duplicate := fields[key.text]; duplicate {
			return nil, false
		}
		value := jwtRange{i, i + 1}
		j := i + 1
		if j < r.end-1 && tokens[j].text == ":" {
			value.start = j + 1
			j = value.start
			for j < r.end-1 && tokens[j].text != "," {
				if tokens[j].pair > j {
					j = tokens[j].pair
				}
				j++
			}
			value.end = j
			if value.start == value.end {
				return nil, false
			}
		} else if j < r.end-1 && tokens[j].text != "," {
			return nil, false
		}
		fields[key.text] = value
		if j < r.end-1 {
			if tokens[j].text != "," {
				return nil, false
			}
			j++
		}
		i = j
	}
	return fields, true
}
func jwtLiteral(tokens []jsToken, r jwtRange) string {
	if r.end-r.start == 1 && tokens[r.start].kind == 's' && cryptodb.JWTSelector(tokens[r.start].text) {
		return tokens[r.start].text
	}
	return "unknown"
}
func jwtCallRequest(tokens []jsToken, open, close int, library, api string) (string, string) {
	args, valid := jwtArguments(tokens, open, close)
	role := "unresolved"
	selector := "unknown"
	if !valid {
		return role, selector
	}
	switch api {
	case "sign":
		if library == "jsonwebtoken" {
			if len(args) < 2 || len(args) > 4 {
				return role, selector
			}
			role = "signing"
			if len(args) < 3 {
				return role, selector
			}
			fields, ok := jwtObject(tokens, args[2])
			if !ok {
				return role, selector
			}
			if h, exists := fields["header"]; exists {
				header, ok := jwtObject(tokens, h)
				if !ok {
					return role, selector
				}
				if alg, exists := header["alg"]; exists {
					return role, jwtLiteral(tokens, alg)
				}
			}
			if alg, ok := fields["algorithm"]; ok {
				selector = jwtLiteral(tokens, alg)
			}
			return role, selector
		}
		if len(args) != 1 {
			return role, selector
		}
		role = "signing"
	case "verify":
		if library == "jsonwebtoken" {
			if len(args) >= 2 && len(args) <= 4 {
				role = "verification"
			}
			return role, selector
		}
		if len(args) != 3 {
			return role, selector
		}
		return "verification", jwtLiteral(tokens, args[1])
	case "createSign":
		if len(args) != 1 {
			return role, selector
		}
		role = "signing-factory"
	case "createVerify":
		if len(args) > 1 {
			return role, selector
		}
		role = "verification-factory"
		if len(args) == 0 {
			return role, selector
		}
		fields, ok := jwtObject(tokens, args[0])
		if ok {
			if alg, exists := fields["algorithm"]; exists {
				selector = jwtLiteral(tokens, alg)
			}
		}
		return role, selector
	}
	fields, ok := jwtObject(tokens, args[0])
	if !ok {
		return role, selector
	}
	header, ok := fields["header"]
	if !ok {
		return role, selector
	}
	h, ok := jwtObject(tokens, header)
	if !ok {
		return role, selector
	}
	if alg, exists := h["alg"]; exists {
		selector = jwtLiteral(tokens, alg)
	}
	return role, selector
}

func (a *jsJWTAnalyzer) Analyze(line int, raw string) Line {
	if a.failed {
		return Line{Number: line, Detector: "javascript-jwt-unverified-v1", Kind: "syntax-filtered"}
	}
	l := a.base.Analyze(line, raw)
	l.Facts = append(append([]string(nil), l.Facts...), a.facts[line]...)
	if len(a.facts[line]) > 0 {
		l.Searchable = strings.Join(l.Facts, " ")
		l.Kind = "code"
	}
	return l
}
func (a *jsJWTAnalyzer) BudgetExceeded() bool { return a.failed }
func (a *jsJWTAnalyzer) DetectorForRule(line int, rule string) string {
	name := a.Analyze(line, "").Detector
	if rule == cryptodb.JavaScriptJWTRule {
		if strings.HasPrefix(name, "javascript-tree-sitter-") {
			return "javascript-tree-sitter-v4"
		}
		if strings.HasPrefix(name, "javascript-lexical-") {
			return "javascript-lexical-v4"
		}
	}
	return name
}
func (a *jsJWTAnalyzer) AllowsRule(line int, rule string) bool {
	if rule == cryptodb.JavaScriptJWTRule {
		return len(a.facts[line]) > 0
	}
	if a.failed {
		return false
	}
	if f, ok := a.base.(RuleFilter); ok {
		return f.AllowsRule(line, rule)
	}
	return true
}
func (a *jsJWTAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	if rule == cryptodb.JavaScriptJWTRule {
		return append([]string(nil), a.facts[line]...), true
	}
	if a.failed {
		return nil, true
	}
	if f, ok := a.base.(RuleFilter); ok {
		if facts, restricted := f.RuleFacts(line, rule); restricted {
			return facts, true
		}
	}
	l := a.base.Analyze(line, "")
	facts := append([]string(nil), l.Facts...)
	if l.Searchable != "" {
		facts = append(facts, l.Searchable)
	}
	return facts, true
}
