package detector

import (
	"strconv"
	"strings"

	"github.com/example/pqcscan/internal/cryptodb"
)

// This is a bounded data-only expression reader, not a Java compiler. Strings
// outside the public selector allowlist are discarded, not retained as facts.
type javaConfigToken struct {
	text                    string
	kind                    byte
	start, end, pair, scope int
}
type javaConfigScope struct {
	parent     int
	kind, name string
}
type javaConfigValue struct {
	start, end, scope, declaration int
	kind                           byte
}
type javaConfigMethod struct {
	value         javaConfigValue
	parameter     string
	parameterKind byte
	class         int
}
type javaConfiguration struct {
	tokens             []javaConfigToken
	scopes             map[int]javaConfigScope
	bindings           map[string]int
	constants          map[string][]javaConfigValue
	methods            map[string][]javaConfigMethod
	simpleKeyGenerator bool
	disableTrace       bool
}

func javaPublicSelector(value string) bool {
	if cryptodb.JavaJCASelector("MessageDigest", value) != "" || cryptodb.JavaJCASelector("SecretKeyFactory", value) != "" {
		return true
	}
	switch value {
	case "HmacMD5", "HmacSHA1", "HmacSHA256", "HmacSHA384", "HmacSHA512", "AES", "DES", "DESede", "ChaCha20":
		return true
	}
	return false
}

func javaConfigKind(typ string) byte {
	if typ == "String" {
		return 's'
	}
	if typ == "int" {
		return 'n'
	}
	return 0
}
func javaTypedConfig(value string, kind byte) string {
	if kind == 's' && javaPublicSelector(value) {
		return value
	}
	if kind == 'n' {
		n, err := strconv.Atoi(value)
		if err == nil && n > 0 && n <= 65536 && strconv.Itoa(n) == value {
			return value
		}
	}
	return ""
}

func newJavaConfiguration(source []byte) (*javaConfiguration, bool) {
	c := &javaConfiguration{scopes: map[int]javaConfigScope{}, bindings: map[string]int{}, constants: map[string][]javaConfigValue{}, methods: map[string][]javaConfigMethod{}}
	masked := maskJavaStrings(source)
	for _, m := range localTypeDeclaration.FindAllSubmatch(masked, -1) {
		if string(m[1]) == "String" {
			c.disableTrace = true
		}
	}
	for _, m := range javaExplicitImport.FindAllSubmatch(masked, -1) {
		q := string(m[1])
		if strings.HasSuffix(q, ".String") {
			c.disableTrace = true
		}
	}
	c.simpleKeyGenerator = javaCryptoImports(masked)["KeyGenerator"] && !localCryptoTypes(".java", masked)["KeyGenerator"]
	var stack []int
	scope := -1
	for i := 0; i < len(source); {
		b := source[i]
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			i++
			continue
		}
		start, text, kind := i, "", byte('p')
		if b == '"' || b == '\'' {
			if b == '"' && i+2 < len(source) && source[i+1] == '"' && source[i+2] == '"' {
				i += 3
				closed := false
				for i < len(source) {
					if source[i] == '\\' {
						i += 2
						continue
					}
					if i+2 < len(source) && source[i] == '"' && source[i+1] == '"' && source[i+2] == '"' {
						i += 3
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, false
				}
				c.tokens = append(c.tokens, javaConfigToken{"", 's', start, i, -1, scope})
				if len(c.tokens) > 65536 {
					return nil, false
				}
				continue
			}
			quote := b
			i++
			begin := i
			escaped := false
			for i < len(source) && source[i] != quote {
				if source[i] == '\\' {
					escaped = true
					i++
				}
				i++
			}
			if i >= len(source) {
				return nil, false
			}
			if quote == '"' && !escaped && i-begin <= 32 && javaPublicSelector(string(source[begin:i])) {
				text = string(source[begin:i])
			}
			i++
			kind = 's'
		} else if javaIdentifierStart(b) {
			i++
			for i < len(source) && javaIdentifierPart(source[i]) {
				i++
			}
			text = string(source[start:i])
			kind = 'i'
		} else if b >= '0' && b <= '9' {
			i++
			for i < len(source) && (javaIdentifierPart(source[i]) || source[i] == '.') {
				i++
			}
			text = string(source[start:i])
			kind = 'n'
		} else {
			if b == 0 || b >= 128 {
				return nil, false
			}
			i++
			text = string(b)
			if i < len(source) {
				two := string(source[start : i+1])
				switch two {
				case "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "++", "--", "->", "::", "&&", "||":
					text = two
					i++
				}
			}
		}
		if len(c.tokens) == 65536 {
			return nil, false
		}
		idx := len(c.tokens)
		c.tokens = append(c.tokens, javaConfigToken{text, kind, start, i, -1, scope})
		c.disableTrace = c.disableTrace || text == "->" || text == "::" || text == "extends" || text == "implements"
		if text == "(" || text == "[" || text == "{" {
			if len(stack) == 256 {
				return nil, false
			}
			stack = append(stack, idx)
			if text == "{" {
				c.scopes[idx] = javaConfigScope{parent: scope, kind: "block"}
				scope = idx
			}
		} else if text == ")" || text == "]" || text == "}" {
			if len(stack) == 0 {
				return nil, false
			}
			open := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if text == ")" && c.tokens[open].text != "(" || text == "]" && c.tokens[open].text != "[" || text == "}" && c.tokens[open].text != "{" {
				return nil, false
			}
			c.tokens[idx].pair = open
			c.tokens[open].pair = idx
			if text == "}" {
				scope = c.scopes[open].parent
			}
		}
	}
	if len(stack) > 0 {
		return nil, false
	}
	// Scope classification and method headers are intentionally narrow.
	methodCount := 0
	for i, t := range c.tokens {
		if t.text != "{" {
			continue
		}
		begin := c.statementStart(i)
		for j := begin; j+1 < i; j++ {
			if c.tokens[j].text == "class" {
				s := c.scopes[i]
				s.kind, s.name = "class", c.tokens[j+1].text
				c.scopes[i] = s
				break
			}
		}
		if c.scopes[i].kind == "class" {
			continue
		}
		for j := i - 1; j >= begin; j-- {
			if c.tokens[j].text != ")" {
				continue
			}
			open := c.tokens[j].pair
			if open <= begin || c.tokens[open-1].kind != 'i' || javaControlWord(c.tokens[open-1].text) {
				break
			}
			anonymous := false
			for k := begin; k < open; k++ {
				anonymous = anonymous || c.tokens[k].text == "new"
			}
			if anonymous {
				s := c.scopes[i]
				s.kind = "class"
				c.scopes[i] = s
				break
			}
			s := c.scopes[i]
			s.kind = "method"
			s.name = c.tokens[open-1].text
			c.scopes[i] = s
			methodCount++
			if methodCount > 64 {
				return nil, false
			}
			method := javaConfigMethod{class: c.nearest(i, "class"), value: javaConfigValue{scope: i, declaration: open - 1}}
			if open >= 2 {
				method.value.kind = javaConfigKind(c.tokens[open-2].text)
			}
			private, static := false, false
			for k := begin; k < open-1; k++ {
				private = private || c.tokens[k].text == "private"
				static = static || c.tokens[k].text == "static"
			}
			end := c.tokens[i].pair
			if !private || !static || method.value.kind == 0 || end < 0 || c.tokens[end].end-t.start > 16*1024 {
				c.methods[s.name] = append(c.methods[s.name], method)
				break
			}
			p := open + 1
			if p < j && c.tokens[p].text == "final" {
				p++
			}
			if p < j {
				if p+2 != j || c.tokens[p].text != "String" && c.tokens[p].text != "int" {
					c.methods[s.name] = append(c.methods[s.name], method)
					break
				}
				method.parameter = c.tokens[p+1].text
				method.parameterKind = javaConfigKind(c.tokens[p].text)
			}
			if i+1 < end && c.tokens[i+1].text == "return" && c.tokens[end-1].text == ";" {
				method.value.start, method.value.end = i+2, end-1
				for k := i + 2; k < end-1; k++ {
					if c.tokens[k].text == ";" || c.tokens[k].text == "{" {
						method.value.end = 0
					}
				}
			}
			c.methods[s.name] = append(c.methods[s.name], method)
			break
		}
	}
	constantCount := 0
	for i, t := range c.tokens {
		if t.kind != 'i' || i == 0 || i+1 >= len(c.tokens) {
			continue
		}
		prev, next := c.tokens[i-1], c.tokens[i+1].text
		if (prev.kind == 'i' && !javaControlWord(prev.text) || prev.text == ">" || prev.text == "]" || prev.text == ",") && (next == "=" || next == ";" || next == "," || next == ")" || next == ":" || next == "[") {
			c.bindings[t.text]++
		}
		if javaConfigWrite(c.tokens, i) || prev.text == "++" || prev.text == "--" {
			c.bindings[t.text]++
		}
		if len(c.bindings) > 128 {
			return nil, false
		}
		if i >= 2 && c.tokens[i-2].text == "final" && (prev.text == "String" || prev.text == "int") && next == "=" {
			end := i + 2
			for end < len(c.tokens) && c.tokens[end].text != ";" && c.tokens[end].scope == t.scope {
				end++
			}
			if end-i > 128 || end >= len(c.tokens) || c.tokens[end].text != ";" {
				continue
			}
			isClass := c.scopes[t.scope].kind == "class"
			if isClass && (i < 3 || c.tokens[i-3].text != "static") {
				continue
			}
			c.constants[t.text] = append(c.constants[t.text], javaConfigValue{i + 2, end, t.scope, i, javaConfigKind(prev.text)})
			constantCount++
			if constantCount > 128 {
				return nil, false
			}
		}
	}
	return c, true
}

func javaControlWord(s string) bool {
	switch s {
	case "return", "throw", "new", "class", "interface", "enum", "record", "package", "import", "if", "for", "while", "switch", "catch", "synchronized", "assert", "case", "else", "do", "try", "finally", "final", "static", "private", "public", "protected":
		return true
	}
	return false
}

func javaIdentifierStart(b byte) bool {
	return b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}
func javaIdentifierPart(b byte) bool { return javaIdentifierStart(b) || b >= '0' && b <= '9' }
func javaConfigWrite(tokens []javaConfigToken, i int) bool {
	if i+1 >= len(tokens) {
		return false
	}
	next := tokens[i+1].text
	switch next {
	case "=", "+=", "-=", "*=", "/=", "++", "--":
		return true
	}
	if next == "*" || next == "/" || next == "%" || next == "&" || next == "|" || next == "^" {
		return i+2 < len(tokens) && tokens[i+2].text == "="
	}
	if next == "<" || next == ">" {
		for j := i + 2; j < len(tokens) && j < i+5; j++ {
			s := tokens[j].text
			if s == "=" || s == "<=" || s == ">=" {
				return true
			}
			if s != "<" && s != ">" {
				break
			}
		}
	}
	return false
}
func (c *javaConfiguration) statementStart(i int) int {
	for i > 0 {
		s := c.tokens[i-1].text
		if s == ";" || s == "{" || s == "}" {
			break
		}
		i--
	}
	return i
}
func (c *javaConfiguration) nearest(scope int, kind string) int {
	for scope >= 0 {
		s := c.scopes[scope]
		if s.kind == kind {
			return scope
		}
		if kind == "method" && s.kind == "class" {
			return -1
		}
		scope = s.parent
	}
	return -1
}
func (c *javaConfiguration) containsScope(outer, inner int) bool {
	for inner >= 0 {
		if inner == outer {
			return true
		}
		inner = c.scopes[inner].parent
	}
	return false
}
func (c *javaConfiguration) resolve(start, end, scope, at, depth int, parameter, value string) string {
	if depth >= 4 || start < 0 || end > len(c.tokens) || start >= end {
		return ""
	}
	if end == start+1 {
		t := c.tokens[start]
		if t.kind == 's' {
			return t.text
		}
		if t.kind == 'n' {
			n, err := strconv.Atoi(t.text)
			if err == nil && n > 0 && n <= 65536 && strconv.Itoa(n) == t.text {
				return strconv.Itoa(n)
			}
			return ""
		}
		if t.kind != 'i' {
			return ""
		}
		if c.disableTrace {
			return ""
		}
		if parameter != "" && t.text == parameter {
			return value
		}
		values := c.constants[t.text]
		if len(values) != 1 || c.bindings[t.text] != 2 {
			return ""
		}
		v := values[0]
		if v.declaration >= at || !c.containsScope(v.scope, scope) || c.nearest(v.scope, "class") != c.nearest(scope, "class") {
			return ""
		}
		return javaTypedConfig(c.resolve(v.start, v.end, v.scope, v.declaration, depth+1, "", ""), v.kind)
	}
	if c.disableTrace {
		return ""
	}
	if end >= start+3 && c.tokens[start].kind == 'i' && c.tokens[start+1].text == "(" && c.tokens[start+1].pair == end-1 {
		methods := c.methods[c.tokens[start].text]
		if len(methods) != 1 {
			return ""
		}
		m := methods[0]
		if m.class < 0 || m.class != c.nearest(scope, "class") || m.value.end <= m.value.start {
			return ""
		}
		arg := ""
		if m.parameter != "" {
			arg = javaTypedConfig(c.resolve(start+2, end-1, scope, at, depth+1, parameter, value), m.parameterKind)
			if arg == "" {
				return ""
			}
		} else if end != start+3 {
			return ""
		}
		return javaTypedConfig(c.resolve(m.value.start, m.value.end, m.value.scope, m.value.declaration, depth+1, m.parameter, arg), m.value.kind)
	}
	return ""
}

func (c *javaConfiguration) factoryEnd(start int) (int, bool) {
	for i, t := range c.tokens {
		if t.start != start {
			continue
		}
		for j := i; j < len(c.tokens); j++ {
			if c.tokens[j].text == "(" {
				end := c.tokens[j].pair
				if end < 0 {
					return 0, false
				}
				return c.tokens[end].end, true
			}
		}
	}
	return 0, false
}
func (c *javaConfiguration) factoryArguments(start, end int) (string, int, bool) {
	idx := -1
	for i, t := range c.tokens {
		if t.start == start {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", 0, false
	}
	open := idx
	for open < len(c.tokens) && c.tokens[open].text != "(" {
		open++
	}
	if open >= len(c.tokens) || c.tokens[open].pair < 0 || c.tokens[c.tokens[open].pair].end != end {
		return "", 0, false
	}
	close := c.tokens[open].pair
	algorithm := c.resolve(open+1, close, c.tokens[idx].scope, idx, 0, "", "")
	bits := c.requestedBits(idx, close)
	traced := algorithm != "" && (close != open+2 || c.tokens[open+1].kind != 's') || bits > 0
	return algorithm, bits, traced
}

// Provider overloads are opaque; only the first argument is a selector.
func (c *javaConfiguration) jcaSelector(start, end int) string {
	for idx, t := range c.tokens {
		if t.start != start {
			continue
		}
		open := idx
		for open < len(c.tokens) && c.tokens[open].text != "(" {
			open++
		}
		if open >= len(c.tokens) || c.tokens[open].pair < 0 {
			return ""
		}
		close := c.tokens[open].pair
		if c.tokens[close].end != end || close <= open+1 {
			return ""
		}
		firstEnd, arguments := close, 1
		for i := open + 1; i < close; i++ {
			if c.tokens[i].pair > i {
				i = c.tokens[i].pair
				continue
			}
			if c.tokens[i].text == "," {
				if firstEnd == close {
					firstEnd = i
				}
				arguments++
				if i == open+1 || i+1 == close || c.tokens[i+1].text == "," {
					return ""
				}
			}
		}
		if arguments > 2 {
			return ""
		}
		return c.resolve(open+1, firstEnd, t.scope, idx, 0, "", "")
	}
	return ""
}

func (c *javaConfiguration) requestedBits(factory, close int) int {
	if factory < 3 || c.tokens[factory-1].text != "=" || c.tokens[factory-2].kind != 'i' || c.tokens[factory-3].text != "KeyGenerator" {
		return 0
	}
	decl := factory - 2
	name := c.tokens[decl].text
	scope := c.tokens[decl].scope
	method := c.nearest(scope, "method")
	if method < 0 || c.bindings[name] != 2 || close+1 >= len(c.tokens) || c.tokens[close+1].text != ";" {
		return 0
	}
	start := c.statementStart(factory - 3)
	typeStart := factory - 3
	if typeStart >= 4 && c.tokens[typeStart-4].text == "javax" && c.tokens[typeStart-3].text == "." && c.tokens[typeStart-2].text == "crypto" && c.tokens[typeStart-1].text == "." {
		typeStart -= 4
	} else if !c.simpleKeyGenerator {
		return 0
	}
	if c.tokens[start].text == "final" {
		start++
	}
	if start != typeStart {
		return 0
	}
	init, bits, firstGeneration := 0, 0, -1
	for i := method + 1; i < c.tokens[method].pair; i++ {
		if c.tokens[i].text != name || i == decl {
			continue
		}
		if i+3 >= len(c.tokens) || c.tokens[i+1].text != "." || c.tokens[i+3].text != "(" {
			return 0
		}
		end := c.tokens[i+3].pair
		if end < 0 {
			return 0
		}
		switch c.tokens[i+2].text {
		case "init":
			init++
			if c.tokens[i].scope != scope || c.statementStart(i) != i || end+1 >= len(c.tokens) || c.tokens[end+1].text != ";" || i <= close || firstGeneration >= 0 {
				return 0
			}
			n, err := strconv.Atoi(c.resolve(i+4, end, scope, i, 0, "", ""))
			if err == nil && n > 0 && n <= 65536 {
				bits = n
			}
		case "generateKey":
			if end != i+4 {
				return 0
			}
			firstGeneration = i
		default:
			return 0
		}
	}
	if init != 1 {
		return 0
	}
	return bits
}

// Algorithm names above are public selectors only. No identifier, key argument,
// computed output length or requested OTP digit count is output from this reader.
