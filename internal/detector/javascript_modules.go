package detector

import (
	"context"
	"errors"
	"path"
	"sort"
	"strings"

	"github.com/example/pqcscan/internal/cryptodb"
)

const (
	MaxJavaScriptModuleFiles  = 256
	MaxJavaScriptModuleBytes  = 8 * 1024 * 1024
	MaxJavaScriptModuleTokens = 262144
	maxJSModuleTokens         = 65536
	maxJSModuleBindings       = 64
	maxJSModuleDepth          = 4
	maxJSModuleCalls          = 1024
)

// JavaScriptModules has no filesystem or execution authority. Its input is the
// scanner's already admitted, marker-free source snapshot. All output is
// minimized HMAC evidence; raw arguments and import paths never become facts.
type JavaScriptModules struct {
	modules map[string]*jsModule
	sources map[string][]byte
	invalid []string
	facts   map[string]map[int][]string
}

type jsToken struct {
	text                           string
	kind                           byte
	line, offset, end, pair, depth int
}
type jsFunction struct {
	name             string
	start, body, end int
	params           []string
	constructor      bool
	hashParameter    bool
}
type jsBinding struct {
	name, spec, member string
	declaration        int
	commonJS           bool
}

func (m *jsModule) addBinding(binding jsBinding) {
	if m.declaredBindings == nil {
		m.declaredBindings = map[string]jsBinding{}
	}
	if old, exists := m.declaredBindings[binding.name]; !exists || old.spec != "jws" && old.spec != "jsonwebtoken" {
		m.declaredBindings[binding.name] = binding
	}
	if _, exists := m.bindings[binding.name]; exists {
		m.bindings[binding.name] = jsBinding{name: binding.name, declaration: -1}
		return
	}
	m.bindings[binding.name] = binding
}

type jsModule struct {
	declaredBindings map[string]jsBinding
	tokens           []jsToken
	functions        map[string]jsFunction
	bindings         map[string]jsBinding
	exported         *jsFunction
	exportName       string
	exportNode       bool
}

func NewJavaScriptModules(ctx context.Context, sources map[string][]byte) (*JavaScriptModules, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(sources) > MaxJavaScriptModuleFiles {
		return nil, errors.New("JavaScript module file limit exceeded")
	}
	p := &JavaScriptModules{modules: map[string]*jsModule{}, sources: map[string][]byte{}, facts: map[string]map[int][]string{}}
	var names []string
	bytes := 0
	for name, source := range sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		bytes += len(source)
		if bytes > MaxJavaScriptModuleBytes {
			return nil, errors.New("JavaScript module byte limit exceeded")
		}
		ext := strings.ToLower(path.Ext(name))
		if path.Clean(name) != name || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\\x00") || (ext != ".js" && ext != ".jsx") {
			return nil, errors.New("invalid JavaScript module identity")
		}
		names = append(names, name)
		p.sources[name] = append([]byte(nil), source...)
	}
	sort.Strings(names)
	totalTokens := 0
	for _, name := range names {
		tokens, err := tokenizeJSModule(ctx, p.sources[name])
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			p.invalid = append(p.invalid, name)
			continue
		}
		totalTokens += len(tokens)
		if totalTokens > MaxJavaScriptModuleTokens {
			return nil, errors.New("JavaScript snapshot token limit exceeded")
		}
		module := parseJSModule(tokens)
		if module == nil {
			p.invalid = append(p.invalid, name)
			continue
		}
		p.modules[name] = module
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m := p.modules[name]
		if m == nil {
			continue
		}
		p.facts[name] = map[int][]string{}
		callCount := 0
		for i, t := range m.tokens {
			if i%1024 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if t.kind != 'i' {
				continue
			}
			constructed := i > 0 && m.tokens[i-1].text == "new"
			if i > 0 && (m.tokens[i-1].text == "function" || m.tokens[i-1].text == ".") {
				continue
			}
			open, member := i+1, ""
			if open+2 < len(m.tokens) && m.tokens[open].text == "." {
				member = m.tokens[open+1].text
				open += 2
			}
			if open >= len(m.tokens) || m.tokens[open].text != "(" || m.tokens[open].pair < 0 || m.tokens[m.tokens[open].pair].offset-t.offset > 16*1024 {
				continue
			}
			kind, linked := p.callKind(name, t.text, member, constructed, 0, map[string]bool{})
			if kind == "" {
				continue
			}
			callCount++
			if callCount > maxJSModuleCalls {
				return nil, errors.New("JavaScript module call limit exceeded")
			}
			arg := ""
			if kind == "node" || kind == "constructor" && p.constructorHashInput(name, t.text, 0, map[string]bool{}) {
				arg = p.hashArgument(m, open)
			}
			fact := "hmac.new(" + arg + ")"
			if kind == "node" {
				fact = "crypto.createHmac(" + arg + ")"
			}
			line := t.line
			if constructed {
				line = m.tokens[i-1].line
			}
			p.facts[name][line] = appendUnique(p.facts[name][line], fact)
			if linked {
				p.facts[name][line] = appendUnique(p.facts[name][line], "hmac.local-module-v1")
			}
		}
	}
	return p, nil
}

func (p *JavaScriptModules) InvalidFiles() []string { return append([]string(nil), p.invalid...) }

func (p *JavaScriptModules) Analyzer(name string) Analyzer {
	return p.wrap(name, ForSource(name, p.sources[name]))
}
func (p *JavaScriptModules) wrap(name string, base Analyzer) Analyzer {
	return &jsModuleAnalyzer{base: base, facts: p.facts[name]}
}

type jsModuleAnalyzer struct {
	base  Analyzer
	facts map[int][]string
}

func (a *jsModuleAnalyzer) Analyze(line int, raw string) Line {
	result := a.base.Analyze(line, raw)
	if result.Detector == "javascript-tree-sitter-v2" {
		result.Detector = "javascript-tree-sitter-v3"
	}
	if result.Detector == "javascript-lexical-v2" {
		result.Detector = "javascript-lexical-v3"
	}
	if facts := a.facts[line]; len(facts) > 0 {
		result.Searchable = strings.Join(facts, " ")
		result.Facts = append([]string(nil), facts...)
		result.Kind = "code"
		result.Confidence = "MEDIUM"
	}
	return result
}
func (a *jsModuleAnalyzer) AllowsRule(line int, rule string) bool {
	if rule == "javascript-jwt-signature" || rule == cryptodb.JavaScriptWebCryptoRule {
		if f, ok := a.base.(RuleFilter); ok {
			return f.AllowsRule(line, rule)
		}
		return false
	}
	if rule == "hmac" {
		return len(a.facts[line]) > 0
	}
	if len(a.facts[line]) > 0 {
		return false
	} // hash-in-HMAC context stays with the HMAC policy
	if filter, ok := a.base.(RuleFilter); ok {
		return filter.AllowsRule(line, rule)
	}
	return true
}
func (a *jsModuleAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	if rule == "hmac" {
		return append([]string(nil), a.facts[line]...), true
	}
	if filter, ok := a.base.(RuleFilter); ok {
		return filter.RuleFacts(line, rule)
	}
	return nil, false
}

func (a *jsModuleAnalyzer) BudgetExceeded() bool {
	if b, ok := a.base.(AnalysisBudget); ok {
		return b.BudgetExceeded()
	}
	return false
}
func (a *jsModuleAnalyzer) DetectorForRule(line int, rule string) string {
	if rule == "javascript-jwt-signature" || rule == cryptodb.JavaScriptWebCryptoRule {
		if d, ok := a.base.(RuleDetector); ok {
			return d.DetectorForRule(line, rule)
		}
	}
	return a.Analyze(line, "").Detector
}

func tokenizeJSModule(ctx context.Context, source []byte) ([]jsToken, error) {
	if len(source) > 2*1024*1024 {
		return nil, errors.New("JavaScript source limit exceeded")
	}
	var tokens []jsToken
	var stack []int
	line := 1
	for i := 0; i < len(source); {
		if i%1024 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		b := source[i]
		if b == '\n' {
			line++
			i++
			continue
		}
		if b == ' ' || b == '\t' || b == '\r' {
			i++
			continue
		}
		if b == 0 {
			return nil, errors.New("invalid JavaScript source")
		}
		if b == '/' && i+1 < len(source) && source[i+1] == '/' {
			for i < len(source) && source[i] != '\n' {
				i++
			}
			continue
		}
		if b == '/' && i+1 < len(source) && source[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < len(source) {
				if source[i] == '\n' {
					line++
				}
				if source[i] == '*' && source[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("invalid JavaScript comment")
			}
			continue
		}
		start, tokenLine, kind, text := i, line, byte('p'), ""
		if b == '\'' || b == '"' || b == '`' {
			quote := b
			i++
			contentStart := i
			escaped, closed := false, false
			for i < len(source) {
				c := source[i]
				if c == '\n' {
					line++
				}
				if c == '\\' {
					escaped = true
					i += 2
					continue
				}
				if c == quote {
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("invalid JavaScript string")
			}
			kind = 's'
			if quote != '`' && !escaped && i-contentStart <= 128 {
				value := string(source[contentStart:i])
				if jsHMACHashName.MatchString(value) || safeJSModuleSpec(value) || value == "crypto" || value == "node:crypto" || value == "create-hash/md5" || value == "jws" || value == "jsonwebtoken" || value == "algorithm" || value == "header" || value == "alg" || value == "HMAC" || value == "RSA-OAEP" || value == "name" || value == "hash" || value == "subtle" || webCryptoOtherAlgorithm(value) || cryptodb.JWTSelector(value) {
					text = value
				}
			}
			i++
		} else if jsIdentifierStart(b) {
			i++
			for i < len(source) && jsIdentifierPart(source[i]) {
				i++
			}
			kind = 'i'
			text = string(source[start:i])
		} else if b >= '0' && b <= '9' {
			i++
			for i < len(source) && jsIdentifierPart(source[i]) {
				i++
			}
			kind = 'n'
			text = string(source[start:i])
		} else if b == '/' && jsRegexPosition(tokens) {
			i++
			escaped, inClass, closed := false, false, false
			for i < len(source) {
				c := source[i]
				if c == '\n' || c == '\r' {
					return nil, errors.New("invalid JavaScript regex")
				}
				if escaped {
					escaped = false
					i++
					continue
				}
				if c == '\\' {
					escaped = true
					i++
					continue
				}
				if c == '[' {
					inClass = true
				}
				if c == ']' {
					inClass = false
				}
				if c == '/' && !inClass {
					closed = true
					i++
					break
				}
				i++
			}
			if !closed {
				return nil, errors.New("invalid JavaScript regex")
			}
			for i < len(source) && jsIdentifierPart(source[i]) {
				i++
			}
			kind = 'x'
		} else {
			text = string(b)
			i++
			if i < len(source) && strings.Contains("=+-!&|", text) && (source[i] == b || source[i] == '=' || b == '=' && source[i] == '>') {
				text += string(source[i])
				i++
			}
		}
		t := jsToken{text: text, kind: kind, line: tokenLine, offset: start, end: i, pair: -1, depth: len(stack)}
		index := len(tokens)
		tokens = append(tokens, t)
		if len(tokens) > maxJSModuleTokens {
			return nil, errors.New("JavaScript token limit exceeded")
		}
		if text == "(" || text == "{" || text == "[" {
			stack = append(stack, index)
			if len(stack) > 256 {
				return nil, errors.New("JavaScript delimiter depth exceeded")
			}
		}
		if text == ")" || text == "}" || text == "]" {
			if len(stack) == 0 {
				return nil, errors.New("invalid JavaScript delimiters")
			}
			open := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if !matchingJSPair(tokens[open].text, text) {
				return nil, errors.New("invalid JavaScript delimiters")
			}
			tokens[open].pair = index
			tokens[index].pair = open
		}
	}
	if len(stack) != 0 {
		return nil, errors.New("invalid JavaScript delimiters")
	}
	return tokens, ctx.Err()
}
func jsIdentifierStart(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_' || b == '$'
}
func jsIdentifierPart(b byte) bool { return jsIdentifierStart(b) || b >= '0' && b <= '9' }
func matchingJSPair(a, b string) bool {
	return a == "(" && b == ")" || a == "{" && b == "}" || a == "[" && b == "]"
}
func jsRegexPosition(tokens []jsToken) bool {
	if len(tokens) == 0 {
		return true
	}
	last := tokens[len(tokens)-1]
	if last.text == ")" && last.pair > 0 {
		switch tokens[last.pair-1].text {
		case "if", "while", "for", "with", "switch", "catch":
			return true
		}
	}
	switch tokens[len(tokens)-1].text {
	case "=", "(", "[", "{", ",", ":", ";", "return", "!", "&&", "||", "=>":
		return true
	}
	return false
}
func jsStatementEnd(tokens []jsToken, end int) bool {
	if end+1 >= len(tokens) {
		return true
	}
	next := tokens[end+1]
	if next.text == ";" || next.text == "}" {
		return true
	}
	switch next.text {
	case ".", "[", "(", "?", "+", "-", "*", "/", "&&", "||", "=":
		return false
	}
	return next.line > tokens[end].line
}
func safeJSModuleSpec(s string) bool {
	if !strings.HasPrefix(s, "./") && !strings.HasPrefix(s, "../") || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("./_-", c)) {
			return false
		}
	}
	return true
}

func parseJSModule(tokens []jsToken) *jsModule {
	m := &jsModule{tokens: tokens, functions: map[string]jsFunction{}, bindings: map[string]jsBinding{}}
	for i, t := range tokens {
		if t.text == "function" && t.depth == 0 && jsFunctionDeclaration(tokens, i) {
			if f, ok := parseJSFunction(tokens, i); ok && f.name != "" {
				m.functions[f.name] = f
			}
		}
		if t.depth != 0 {
			continue
		}
		if (t.text == "const" || t.text == "var" || t.text == "let") && i+6 < len(tokens) && tokens[i+1].kind == 'i' && tokens[i+2].text == "=" && tokens[i+3].text == "require" && tokens[i+4].text == "(" && tokens[i+4].pair == i+6 && tokens[i+5].kind == 's' && jsStatementEnd(tokens, i+6) {
			name := tokens[i+1].text
			m.addBinding(jsBinding{name: name, spec: tokens[i+5].text, declaration: i + 1, commonJS: true})
		}
		if t.text == "import" && i+3 < len(tokens) && tokens[i+1].kind == 'i' && tokens[i+2].text == "from" && tokens[i+3].kind == 's' && jsStatementEnd(tokens, i+3) {
			name := tokens[i+1].text
			m.addBinding(jsBinding{name: name, spec: tokens[i+3].text, declaration: i + 1})
		}
		if t.text == "import" && i+5 < len(tokens) && tokens[i+1].text == "*" && tokens[i+2].text == "as" && tokens[i+3].kind == 'i' && tokens[i+4].text == "from" && tokens[i+5].kind == 's' && jsStatementEnd(tokens, i+5) {
			m.addBinding(jsBinding{name: tokens[i+3].text, spec: tokens[i+5].text, declaration: i + 3})
		}
		if t.text == "import" && i+1 < len(tokens) && tokens[i+1].text == "{" {
			close := tokens[i+1].pair
			if close >= i+3 && close+2 < len(tokens) && tokens[close+1].text == "from" && tokens[close+2].kind == 's' && jsStatementEnd(tokens, close+2) {
				if !m.addNamedBindings(tokens, i+2, close, tokens[close+2].text, "as", false) {
					return nil
				}
			}
		}
		if (t.text == "const" || t.text == "let" || t.text == "var") && i+1 < len(tokens) && tokens[i+1].text == "{" {
			close := tokens[i+1].pair
			if close > i+2 && close+5 < len(tokens) && tokens[close+1].text == "=" && tokens[close+2].text == "require" && tokens[close+3].text == "(" && tokens[close+3].pair == close+5 && tokens[close+4].kind == 's' && jsStatementEnd(tokens, close+5) {
				if !m.addNamedBindings(tokens, i+2, close, tokens[close+4].text, ":", true) {
					return nil
				}
			}
		}
	}
	if len(m.bindings) > maxJSModuleBindings || len(m.functions) > maxJSModuleBindings {
		return nil
	}
	for name, binding := range m.bindings {
		if binding.declaration < 1 || !safeJSBinding(tokens, name, binding.declaration) || binding.spec == "" || commonJSShadowed(tokens) && binding.commonJS {
			delete(m.bindings, name)
		}
	}
	for name, f := range m.functions {
		if !safeJSBinding(tokens, name, f.start+1) {
			delete(m.functions, name)
		}
	}
	exports := 0
	for i, t := range tokens {
		value := -1
		if t.text == "module" && i+4 < len(tokens) && tokens[i+1].text == "." && tokens[i+2].text == "exports" && tokens[i+3].text == "=" && safeJSBinding(tokens, "module", i) {
			value = i + 4
		}
		if t.text == "export" && t.depth == 0 && i+2 < len(tokens) && tokens[i+1].text == "default" {
			value = i + 2
		}
		if value < 0 {
			continue
		}
		exports++
		if t.depth != 0 {
			exports++
			continue
		}
		if tokens[value].text == "require" && !commonJSShadowed(tokens) && value+5 < len(tokens) && tokens[value+1].text == "(" && tokens[value+1].pair == value+3 && (tokens[value+2].text == "crypto" || tokens[value+2].text == "node:crypto") && tokens[value+4].text == "." && tokens[value+5].text == "createHmac" && jsStatementEnd(tokens, value+5) {
			m.exportNode = true
			continue
		}
		if tokens[value].text == "function" {
			if f, ok := parseJSFunction(tokens, value); ok && jsStatementEnd(tokens, f.end) {
				m.exported = &f
			}
		} else if tokens[value].kind == 'i' && jsStatementEnd(tokens, value) {
			m.exportName = tokens[value].text
		}
	}
	if exports != 1 {
		m.exported = nil
		m.exportName = ""
		m.exportNode = false
	}
	return m
}

func jsFunctionDeclaration(tokens []jsToken, i int) bool {
	if i == 0 {
		return true
	}
	switch tokens[i-1].text {
	case "=", "?", ":", ",", "return", "(", "[", "+", "-", "=>":
		return false
	}
	return true
}
func (m *jsModule) addNamedBindings(tokens []jsToken, start, end int, spec, separator string, commonJS bool) bool {
	var pending []jsBinding
	for j := start; j < end; {
		if tokens[j].kind != 'i' {
			return false
		}
		member := tokens[j].text
		name := member
		declaration := j
		j++
		if j < end && tokens[j].text == separator {
			if j+1 >= end || tokens[j+1].kind != 'i' {
				return false
			}
			name = tokens[j+1].text
			declaration = j + 1
			j += 2
		}
		pending = append(pending, jsBinding{name: name, spec: spec, member: member, declaration: declaration, commonJS: commonJS})
		if j < end {
			if tokens[j].text != "," {
				return false
			}
			j++
		}
	}
	for _, binding := range pending {
		m.addBinding(binding)
	}
	return true
}

func parseJSFunction(tokens []jsToken, start int) (jsFunction, bool) {
	f, ok := parseJSFunctionHeader(tokens, start)
	if !ok {
		return f, false
	}
	inner, outer, pad36, pad5c := false, false, false, false
	for j := f.body + 1; j < f.end; j++ {
		if tokens[j].text == "class" {
			return f, false
		}
		if tokens[j].text == "=>" && j+1 < f.end && tokens[j+1].text == "{" && tokens[j+1].pair >= 0 {
			j = tokens[j+1].pair
			continue
		}
		if tokens[j].text == "function" {
			if end, ok := nestedJSFunctionEnd(tokens, j); ok {
				j = end
				continue
			}
			return f, false
		}
		switch tokens[j].text {
		case "_ipad":
			inner = true
		case "_opad":
			outer = true
		}
		if tokens[j].text == "^" && j+1 < f.end {
			switch strings.ToLower(tokens[j+1].text) {
			case "0x36":
				pad36 = true
			case "0x5c":
				pad5c = true
			}
		}
	}
	f.constructor = inner && outer && pad36 && pad5c
	if len(f.params) > 0 {
		writes, exact := 0, false
		for j := f.body + 1; j+4 < f.end; j++ {
			if tokens[j].text == "this" && tokens[j+1].text == "." && tokens[j+2].text == "_alg" && tokens[j+3].text == "=" {
				writes++
				exact = tokens[j+4].text == f.params[0] && jsStatementEnd(tokens, j+4)
			}
			if tokens[j].text == f.params[0] && (tokens[j+1].text == "=" || tokens[j+1].text == "++" || tokens[j+1].text == "--") {
				writes += 2
			}
		}
		f.hashParameter = writes == 1 && exact
	}
	return f, true
}

func nestedJSFunctionEnd(tokens []jsToken, start int) (int, bool) {
	i := start + 1
	if i < len(tokens) && tokens[i].kind == 'i' {
		i++
	}
	if i >= len(tokens) || tokens[i].text != "(" || tokens[i].pair < 0 {
		return 0, false
	}
	body := tokens[i].pair + 1
	if body >= len(tokens) || tokens[body].text != "{" || tokens[body].pair < 0 {
		return 0, false
	}
	return tokens[body].pair, true
}
func parseJSFunctionHeader(tokens []jsToken, start int) (jsFunction, bool) {
	f := jsFunction{start: start}
	if start > 0 && tokens[start-1].text == "async" {
		return f, false
	}
	i := start + 1
	if i < len(tokens) && tokens[i].kind == 'i' {
		f.name = tokens[i].text
		i++
	}
	if i >= len(tokens) || tokens[i].text != "(" || tokens[i].pair < 0 {
		return f, false
	}
	close := tokens[i].pair
	for j := i + 1; j < close; j++ {
		if (j-i)%2 == 1 {
			if tokens[j].kind != 'i' {
				return f, false
			}
			f.params = append(f.params, tokens[j].text)
		} else if tokens[j].text != "," {
			return f, false
		}
	}
	if close+1 >= len(tokens) || tokens[close+1].text != "{" || tokens[close+1].pair < 0 {
		return f, false
	}
	f.body = close + 1
	f.end = tokens[f.body].pair
	if tokens[f.end].offset-tokens[f.body].offset > 16*1024 {
		return f, false
	}
	return f, true
}

func commonJSShadowed(tokens []jsToken) bool { return !safeJSBinding(tokens, "require", -1) }
func safeJSBinding(tokens []jsToken, name string, declaration int) bool {
	for i, t := range tokens {
		if t.text == "catch" && i+1 < len(tokens) && tokens[i+1].text == "(" && tokens[i+1].pair >= 0 {
			for j := i + 2; j < tokens[i+1].pair; j++ {
				if tokens[j].text == name {
					return false
				}
			}
		}
		if (t.text == "{" || t.text == "[") && t.pair >= 0 && t.pair+1 < len(tokens) && tokens[t.pair+1].text == "=" {
			for j := i + 1; j < t.pair; j++ {
				if tokens[j].text == name && j != declaration {
					return false
				}
			}
		}
		if (t.text == "const" || t.text == "let" || t.text == "var") && i+1 < len(tokens) && (tokens[i+1].text == "{" || tokens[i+1].text == "[") && tokens[i+1].pair >= 0 {
			for j := i + 2; j < tokens[i+1].pair; j++ {
				if tokens[j].text == name && j != declaration {
					return false
				}
			}
		}
		if t.text == "function" {
			open := i + 1
			if open < len(tokens) && tokens[open].kind == 'i' {
				open++
			}
			if open < len(tokens) && tokens[open].text == "(" && tokens[open].pair >= 0 {
				for j := open + 1; j < tokens[open].pair; j++ {
					if tokens[j].text == name {
						return false
					}
				}
			}
		}
		if t.text == "(" && t.pair >= 0 && t.pair+1 < len(tokens) && tokens[t.pair+1].text == "=>" {
			for j := i + 1; j < t.pair; j++ {
				if tokens[j].text == name {
					return false
				}
			}
		}
		if t.text == "(" && t.pair >= 0 && t.pair+1 < len(tokens) && tokens[t.pair+1].text == "{" && i > 0 && tokens[i-1].kind == 'i' {
			switch tokens[i-1].text {
			case "if", "while", "for", "switch", "with":
			default:
				for j := i + 1; j < t.pair; j++ {
					if tokens[j].text == name {
						return false
					}
				}
			}
		}
		if t.text != name || i == declaration || i > 0 && tokens[i-1].text == "." {
			continue
		}
		if i > 0 && (tokens[i-1].text == "var" || tokens[i-1].text == "let" || tokens[i-1].text == "const" || tokens[i-1].text == "function" || tokens[i-1].text == "import" || tokens[i-1].text == "class") {
			return false
		}
		if i+1 < len(tokens) && (tokens[i+1].text == "=" || tokens[i+1].text == "+=" || tokens[i+1].text == "-=" || tokens[i+1].text == "++" || tokens[i+1].text == "--") {
			return false
		}
		if i+1 < len(tokens) && tokens[i+1].text == "=>" {
			return false
		}
		if i > 0 && (tokens[i-1].text == "++" || tokens[i-1].text == "--") || i+1 < len(tokens) && tokens[i+1].text == "[" {
			return false
		}
		if i+3 < len(tokens) && tokens[i+1].text == "." && tokens[i+3].text == "=" {
			return false
		}
	}
	return true
}

func (p *JavaScriptModules) resolve(from, spec string) string {
	if !safeJSModuleSpec(spec) {
		return ""
	}
	base := path.Clean(path.Join(path.Dir(from), spec))
	if base == ".." || strings.HasPrefix(base, "../") {
		return ""
	}
	var candidates []string
	ext := strings.ToLower(path.Ext(base))
	if ext == ".js" || ext == ".jsx" {
		candidates = []string{base}
	} else if ext == "" {
		candidates = []string{base + ".js", base + ".jsx"}
	} else {
		return ""
	}
	found := ""
	for _, name := range candidates {
		if p.modules[name] != nil {
			if found != "" {
				return ""
			}
			found = name
		}
	}
	return found
}
func (p *JavaScriptModules) exportKind(name string, depth int, seen map[string]bool) string {
	if depth > maxJSModuleDepth || seen[name] {
		return ""
	}
	m := p.modules[name]
	if m == nil {
		return ""
	}
	if m.exportNode {
		return "factory"
	}
	seen[name] = true
	defer delete(seen, name)
	f := m.exported
	if f == nil && m.exportName != "" {
		if local, ok := m.functions[m.exportName]; ok {
			f = &local
		} else if binding, ok := m.bindings[m.exportName]; ok {
			target := p.resolve(name, binding.spec)
			return p.exportKind(target, depth+1, seen)
		}
	}
	if f == nil {
		return ""
	}
	if f.constructor {
		return "constructor"
	}
	returns := 0
	for i := f.body + 1; i < f.end; i++ {
		if m.tokens[i].text == "class" {
			return ""
		}
		if m.tokens[i].text == "=>" && i+1 < f.end && m.tokens[i+1].text == "{" && m.tokens[i+1].pair >= 0 {
			i = m.tokens[i+1].pair
			continue
		}
		if m.tokens[i].text == "function" {
			if nested, ok := parseJSFunctionHeader(m.tokens, i); ok {
				i = nested.end
				continue
			}
			return ""
		}
		if m.tokens[i].text != "return" {
			continue
		}
		returns++
		j := i + 1
		if j >= f.end || m.tokens[j].line != m.tokens[i].line {
			return ""
		}
		constructed := j < f.end && m.tokens[j].text == "new"
		if constructed {
			j++
		}
		if j+1 >= f.end || m.tokens[j].kind != 'i' || m.tokens[j+1].text != "(" {
			return ""
		}
		kind, _ := p.callKind(name, m.tokens[j].text, "", constructed, depth+1, seen)
		if kind == "" {
			return ""
		}
		end := m.tokens[j+1].pair
		if end < 0 || end >= f.end {
			return ""
		}
		if !jsStatementEnd(m.tokens, end) {
			return ""
		}
		i = end
	}
	if returns > 0 {
		return "factory"
	}
	return ""
}
func (p *JavaScriptModules) callKind(file, name, member string, constructed bool, depth int, seen map[string]bool) (string, bool) {
	m := p.modules[file]
	if m == nil || depth > maxJSModuleDepth {
		return "", false
	}
	if f, ok := m.functions[name]; ok && constructed && member == "" && f.constructor {
		return "constructor", false
	}
	b, ok := m.bindings[name]
	if !ok {
		return "", false
	}
	if !constructed && (member == "createHmac" && b.member == "" || member == "" && b.member == "createHmac") && (b.spec == "crypto" || b.spec == "node:crypto") {
		return "node", false
	}
	if member != "" {
		return "", false
	}
	target := p.resolve(file, b.spec)
	kind := p.exportKind(target, depth+1, seen)
	if constructed && kind == "constructor" || !constructed && kind == "factory" {
		return kind, true
	}
	return "", false
}
func (p *JavaScriptModules) hashArgument(m *jsModule, open int) string {
	close := m.tokens[open].pair
	if open+2 >= close {
		return ""
	}
	first := m.tokens[open+1]
	next := m.tokens[open+2]
	if next.text != "," && next.text != ")" {
		return ""
	}
	if first.kind == 's' && jsHMACHashName.MatchString(first.text) {
		return `"` + strings.ToLower(first.text) + `"`
	}
	if first.kind == 'i' {
		if b, ok := m.bindings[first.text]; ok && b.spec == "create-hash/md5" {
			return `"md5"`
		}
	}
	return ""
}

func (p *JavaScriptModules) constructorHashInput(file, name string, depth int, seen map[string]bool) bool {
	if depth > maxJSModuleDepth || seen[file] {
		return false
	}
	m := p.modules[file]
	if m == nil {
		return false
	}
	seen[file] = true
	defer delete(seen, file)
	if name != "" {
		if f, ok := m.functions[name]; ok {
			return f.constructor && f.hashParameter
		}
		if b, ok := m.bindings[name]; ok {
			return p.constructorHashInput(p.resolve(file, b.spec), "", depth+1, seen)
		}
		return false
	}
	if m.exported != nil {
		return m.exported.constructor && m.exported.hashParameter
	}
	if m.exportName != "" {
		if f, ok := m.functions[m.exportName]; ok {
			return f.constructor && f.hashParameter
		}
		if b, ok := m.bindings[m.exportName]; ok {
			return p.constructorHashInput(p.resolve(file, b.spec), "", depth+1, seen)
		}
	}
	return false
}
