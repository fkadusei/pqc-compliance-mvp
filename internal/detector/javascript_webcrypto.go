package detector

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"

	"github.com/example/pqcscan/internal/cryptodb"
)

// jsWebCryptoAnalyzer gives the rule only closed, argument-free facts. The
// underlying parser sees masked arguments and retains its own native/fallback
// behavior for unrelated calls.
type jsWebCryptoAnalyzer struct {
	base   Analyzer
	facts  map[int][]string
	failed bool
}

func webCryptoBase(path string, source []byte) Analyzer {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".js" || ext == ".jsx" {
		return withJavaScriptJWT(path, source)
	}
	return forSourceBase(path, source)
}

func withJavaScriptWebCrypto(path string, source []byte) Analyzer {
	if !bytes.Contains(source, []byte("subtle")) && !bytes.Contains(source, []byte("webcrypto")) {
		return webCryptoBase(path, source)
	}
	tokens, err := tokenizeJSModule(context.Background(), source)
	if err != nil {
		return &jsWebCryptoAnalyzer{failed: true}
	}
	for _, t := range tokens {
		if t.kind == 'p' && len(t.text) > 0 && t.text[0] >= 128 {
			return &jsWebCryptoAnalyzer{failed: true}
		}
	}
	for i, t := range tokens {
		if t.kind == 's' && t.text == "subtle" && i > 0 && tokens[i-1].text == "[" && tokens[i-1].pair == i+1 && i+2 < len(tokens) && tokens[i+2].text == "=" {
			return &jsWebCryptoAnalyzer{failed: true}
		}
	}
	m := parseJSModule(tokens)
	if m == nil {
		// Unsupported import syntax cannot grant Node binding ownership. Exact
		// global receivers can still be considered without those bindings.
		m = &jsModule{tokens: tokens, bindings: map[string]jsBinding{}}
	}
	aliases := webCryptoSubtleAliases(tokens, m)
	masked := append([]byte(nil), source...)
	facts := map[int][]string{}
	count := 0
	for i, t := range tokens {
		if t.kind != 'i' || !webCryptoMethod(t.text) || i+1 >= len(tokens) || tokens[i+1].text != "(" || tokens[i+1].pair < 0 || i < 2 || tokens[i-1].text != "." {
			continue
		}
		close := tokens[i+1].pair
		candidate := tokens[i-2].text == "subtle" || aliases[tokens[i-2].text]
		if !candidate {
			continue
		}
		count++
		if count > 1024 || tokens[close].end-tokens[i-2].offset > 16*1024 {
			return &jsWebCryptoAnalyzer{failed: true}
		}
		owned := false
		if tokens[i-2].text == "subtle" {
			owned = aliases["subtle"] || webCryptoSubtleOwned(tokens, m, i-2)
		} else {
			owned = aliases[tokens[i-2].text]
		}
		role, selector, digest := webCryptoCallRequest(tokens, i+1, close, t.text)
		if owned && selector == "other" {
			continue // Preserve the existing scanner's separate, unsupported-algorithm evidence.
		}
		blankCStyleRange(masked, tokens[i+1].end, tokens[close].offset)
		if !owned {
			continue
		}
		fact := "webcrypto." + t.text + "(<opaque>); role=" + role + "; selector=" + selector + "; digest=" + digest + "; provenance=bounded-webcrypto-v1"
		if cryptodb.WebCryptoSourceParameters([]string{fact}).Valid {
			facts[t.line] = append(facts[t.line], fact)
		}
	}
	return &jsWebCryptoAnalyzer{base: webCryptoBase(path, masked), facts: facts}
}

func webCryptoMethod(name string) bool {
	switch name {
	case "generateKey", "importKey", "sign", "verify", "encrypt", "decrypt":
		return true
	}
	return false
}

func webCryptoOtherAlgorithm(name string) bool {
	switch name {
	case "ECDH", "ECDSA", "AES-GCM", "AES-CBC", "AES-CTR", "AES-KW", "PBKDF2", "HKDF", "RSA-PSS", "RSASSA-PKCS1-v1_5", "Ed25519", "X25519":
		return true
	}
	return false
}

// The first slice accepts global WebCrypto and exact node:crypto webcrypto
// bindings. Any file-wide shadow, write, escape or dynamic prototype mutation
// closes ownership rather than guessing which receiver executes.
func webCryptoSubtleOwned(tokens []jsToken, m *jsModule, i int) bool {
	if i < 2 || tokens[i].text != "subtle" || tokens[i-1].text != "." || tokens[i-2].kind != 'i' {
		return false
	}
	for j, t := range tokens {
		if t.text == "eval" || t.text == "with" || t.text == "defineProperty" || t.text == "setPrototypeOf" {
			return false
		}
		if t.text == "subtle" && j+1 < len(tokens) && (tokens[j+1].text == "=" || tokens[j+1].text == "[") && (j == 0 || tokens[j-1].text != "const" && tokens[j-1].text != "let" && tokens[j-1].text != "var") {
			return false
		}
		if t.text == "subtle" && j+3 < len(tokens) && tokens[j+1].text == "." && webCryptoMethod(tokens[j+2].text) && (tokens[j+3].text == "=" || tokens[j+3].text == "++" || tokens[j+3].text == "--") {
			return false
		}
	}
	root := tokens[i-2].text
	if i >= 4 && tokens[i-3].text == "." && tokens[i-4].kind == 'i' {
		if root == "crypto" && (tokens[i-4].text == "globalThis" || tokens[i-4].text == "window" || tokens[i-4].text == "self") && (i < 6 || tokens[i-5].text != ".") {
			return safeJSBinding(tokens, tokens[i-4].text, -1)
		}
		if root == "webcrypto" {
			if b, ok := m.bindings[tokens[i-4].text]; ok && (b.spec == "node:crypto" || b.spec == "crypto") && b.member == "" && b.declaration < i-4 && safeJSBinding(tokens, b.name, b.declaration) {
				return true
			}
		}
		return false
	}
	if i >= 3 && tokens[i-3].text == "." {
		return false
	}
	if root == "crypto" {
		return safeJSBinding(tokens, "crypto", -1)
	}
	if b, ok := m.bindings[root]; ok && (b.spec == "node:crypto" || b.spec == "crypto") && b.member == "webcrypto" && b.declaration < i-2 {
		return safeJSBinding(tokens, root, b.declaration)
	}
	return false
}

func webCryptoSubtleAliases(tokens []jsToken, m *jsModule) map[string]bool {
	out := map[string]bool{}
	for i, t := range tokens {
		if t.depth != 0 || t.text != "const" || i+4 >= len(tokens) || tokens[i+1].kind != 'i' {
			continue
		}
		name := tokens[i+1].text
		j := i + 2
		if j+2 < len(tokens) && tokens[j].text == ":" && tokens[j+1].text == "SubtleCrypto" {
			j += 2
		}
		if tokens[j].text != "=" || j+2 >= len(tokens) {
			continue
		}
		end := j + 1
		for end+1 < len(tokens) && tokens[end+1].text == "." && end+2 < len(tokens) && tokens[end+2].kind == 'i' {
			end += 2
		}
		if tokens[end].text != "subtle" || !jsStatementEnd(tokens, end) || !webCryptoSubtleOwned(tokens, m, end) || !safeJSBinding(tokens, name, i+1) {
			continue
		}
		safe := true
		for k, use := range tokens {
			if use.kind != 'i' || use.text != name || k == i+1 || k > 0 && tokens[k-1].text == "." {
				continue
			}
			if k+3 >= len(tokens) || tokens[k+1].text != "." || !webCryptoMethod(tokens[k+2].text) || tokens[k+3].text != "(" || tokens[k+3].pair < 0 {
				safe = false
				break
			}
		}
		out[name] = safe
	}
	return out
}

func webCryptoArguments(tokens []jsToken, open, close int) ([]jwtRange, bool) {
	if close == open+1 {
		return nil, true
	}
	start := open + 1
	var out []jwtRange
	for i := start; i < close; i++ {
		if tokens[i].text == "." && i+2 < close && tokens[i+1].text == "." && tokens[i+2].text == "." {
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
	return out, len(out) <= 5
}

func webCryptoCallRequest(tokens []jsToken, open, close int, method string) (role, selector, digest string) {
	role, selector, digest = "unresolved", "unknown", "unknown"
	args, ok := webCryptoArguments(tokens, open, close)
	if !ok {
		return
	}
	want, algorithmIndex := 3, 0
	switch method {
	case "generateKey":
		role = "key-generation-request"
	case "importKey":
		want, algorithmIndex, role = 5, 2, "key-import-request"
	case "sign":
		role = "message-authentication-source"
	case "verify":
		want, role = 4, "verification-source"
	case "encrypt":
		role = "encryption-source"
	case "decrypt":
		role = "decryption-source"
	}
	if len(args) != want {
		return "unresolved", "unknown", "unknown"
	}
	a := args[algorithmIndex]
	if a.end-a.start == 1 && tokens[a.start].kind == 's' {
		selector = tokens[a.start].text
	} else if fields, valid := jwtObject(tokens, a); valid {
		if name, exists := fields["name"]; exists && name.end-name.start == 1 && tokens[name.start].kind == 's' {
			selector = tokens[name.start].text
		}
		if h, exists := fields["hash"]; exists {
			if h.end-h.start == 1 && tokens[h.start].kind == 's' {
				digest = tokens[h.start].text
			} else if obj, valid := jwtObject(tokens, h); valid {
				if name, exists := obj["name"]; exists && name.end-name.start == 1 && tokens[name.start].kind == 's' {
					digest = tokens[name.start].text
				}
			}
		}
	}
	if webCryptoOtherAlgorithm(selector) {
		return role, "other", "unknown"
	}
	if selector != "HMAC" && selector != "RSA-OAEP" {
		if method == "sign" {
			return "unresolved", "unknown", "unknown" // A dynamic sign request may be a signature, not a MAC.
		}
		return role, "unknown", "unknown"
	}
	if digest != "SHA-1" && digest != "SHA-256" && digest != "SHA-384" && digest != "SHA-512" {
		digest = "unknown"
	}
	if method != "generateKey" && method != "importKey" {
		digest = "unknown" // Operation parameters do not establish the key's hash.
	}
	if selector == "HMAC" && (method == "encrypt" || method == "decrypt") || selector == "RSA-OAEP" && (method == "sign" || method == "verify") {
		return "unresolved", "unknown", "unknown"
	}
	return
}

func (a *jsWebCryptoAnalyzer) Analyze(line int, raw string) Line {
	if a.failed {
		return Line{Number: line, Detector: "webcrypto-unverified-v1", Kind: "syntax-filtered"}
	}
	l := a.base.Analyze(line, raw)
	l.Facts = append(append([]string(nil), l.Facts...), a.facts[line]...)
	if len(a.facts[line]) > 0 {
		l.Searchable, l.Kind = strings.Join(l.Facts, " "), "code"
	}
	return l
}

func (a *jsWebCryptoAnalyzer) BudgetExceeded() bool {
	if a.failed {
		return true
	}
	if b, ok := a.base.(AnalysisBudget); ok {
		return b.BudgetExceeded()
	}
	return false
}
func (a *jsWebCryptoAnalyzer) DetectorForRule(line int, rule string) string {
	if rule == cryptodb.JavaScriptWebCryptoRule {
		name := a.base.Analyze(line, "").Detector
		if strings.Contains(name, "tree-sitter") {
			if strings.HasPrefix(name, "typescript-") {
				return "typescript-tree-sitter-v2"
			}
			return "javascript-tree-sitter-v5"
		}
		if strings.HasPrefix(name, "javascript-") {
			return "javascript-lexical-v5"
		}
		return "typescript-lexical-v2"
	}
	if d, ok := a.base.(RuleDetector); ok {
		return d.DetectorForRule(line, rule)
	}
	return a.base.Analyze(line, "").Detector
}
func (a *jsWebCryptoAnalyzer) AllowsRule(line int, rule string) bool {
	if rule == cryptodb.JavaScriptWebCryptoRule {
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
func (a *jsWebCryptoAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	if rule == cryptodb.JavaScriptWebCryptoRule {
		return append([]string(nil), a.facts[line]...), true
	}
	if a.failed {
		return nil, true
	}
	if f, ok := a.base.(RuleFilter); ok {
		return f.RuleFacts(line, rule)
	}
	return nil, false
}
