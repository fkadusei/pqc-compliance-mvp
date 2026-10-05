package detector

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"github.com/example/pqcscan/internal/cryptodb"
)

const (
	maxOpenSSLCallStarts = 8192
	maxOpenSSLRSAFacts   = 1024
	maxOpenSSLCallBytes  = 16 * 1024
)

var openSSLHeader = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*include[ \t]*<openssl/(?:rsa|evp)\.h>[ \t]*$`)
var openSSLShadow = regexp.MustCompile(`(?m)^[ \t]*(?:(?:static|extern|inline)[ \t]+)*(?:RSA|EVP_PKEY|EVP_PKEY_CTX|int|void)[ \t]*\*?[ \t]*(RSA_new|RSA_generate_key_ex|EVP_RSA_gen|EVP_PKEY_CTX_new_id|EVP_PKEY_CTX_new_from_name|EVP_PKEY_CTX_set_rsa_keygen_bits)[ \t]*\(`)
var openSSLDirective = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*(?:define|undef)[ \t]+(RSA_new|RSA_generate_key_ex|EVP_RSA_gen|EVP_PKEY_CTX_new_id|EVP_PKEY_CTX_new_from_name|EVP_PKEY_CTX_set_rsa_keygen_bits)\b`)

// openSSLRSAAnalyzer contributes only closed source roles. It has no authority
// to load headers, expand macros, select a build branch or inspect key bodies.
type openSSLRSAAnalyzer struct {
	base     Analyzer
	facts    map[int][]string
	replaced map[int]map[string]bool
	failed   bool
}

func openSSLSourceExtension(ext string) bool {
	switch ext {
	case ".c", ".cc", ".cpp", ".h", ".hpp":
		return true
	}
	return false
}

func withOpenSSLRSA(path string, source []byte) Analyzer {
	if !bytes.Contains(source, []byte("RSA_new")) && !bytes.Contains(source, []byte("RSA_generate_key_ex")) && !bytes.Contains(source, []byte("EVP_RSA_gen")) && !bytes.Contains(source, []byte("EVP_PKEY_CTX_new_")) && !bytes.Contains(source, []byte("EVP_PKEY_CTX_set_rsa_keygen_bits")) {
		return forSourceBase(path, source)
	}
	a := &openSSLRSAAnalyzer{facts: map[int][]string{}, replaced: map[int]map[string]bool{}}
	if len(source) > 2*1024*1024 {
		a.failed = true
		return a
	}
	safe, ok := sanitizeCStyle(source)
	if !ok {
		a.failed = true
		return a
	}
	searchable := maskCStyleStrings(safe)
	if !openSSLHeader.Match(searchable) {
		a.base = forSourceBase(path, source)
		return a
	}
	shadowed := map[string]bool{}
	for _, row := range openSSLShadow.FindAllSubmatch(searchable, -1) {
		shadowed[string(row[1])] = true
	}
	for _, row := range openSSLDirective.FindAllSubmatch(searchable, -1) {
		shadowed[string(row[1])] = true
	}
	spans := cStyleCallStart.FindAllIndex(searchable, maxOpenSSLCallStarts+1)
	if len(spans) > maxOpenSSLCallStarts {
		a.failed = true
		return a
	}
	masked := append([]byte(nil), source...)
	line, previous := 1, 0
	factCount := 0
	for _, span := range spans {
		start, open := span[0], span[1]-1
		line += bytes.Count(safe[previous:start], []byte{'\n'})
		previous = start
		name := strings.TrimSpace(string(searchable[start:open]))
		role := openSSLRSAAPIRole(name)
		if role == "" || shadowed[name] || openSSLMemberCall(searchable, start) || openSSLDeclaration(searchable, start) {
			continue
		}
		end, balanced := balancedCallEnd(safe, open)
		if !balanced || end-start > maxOpenSSLCallBytes {
			a.failed = true
			return a
		}
		args, valid := openSSLArgumentRanges(safe, open+1, end-1)
		if !valid || !openSSLArityAndSelector(name, safe, args) {
			continue
		}
		fact := "openssl." + name + "(<opaque>); role=" + role + "; selector=RSA; provenance=bounded-openssl-rsa-v1"
		if !cryptodb.OpenSSLRSASourceParameters([]string{fact}).Valid {
			continue
		}
		a.facts[line] = append(a.facts[line], fact)
		factCount++
		if a.replaced[line] == nil {
			a.replaced[line] = map[string]bool{}
		}
		a.replaced[line][name] = true
		if factCount > maxOpenSSLRSAFacts {
			a.failed = true
			return a
		}
		blankCStyleRange(masked, open+1, end-1)
	}
	a.base = forSourceBase(path, masked)
	if _, ok := a.base.(AnalysisBudget); ok && a.base.(AnalysisBudget).BudgetExceeded() {
		a.failed = true
	}
	if factCount > 0 {
		switch a.base.Analyze(1, "").Detector {
		case "c-tree-sitter-v1", "cpp-tree-sitter-v1", "c-family-lexical-v2":
		default:
			a.failed = true
		}
	}
	return a
}

func openSSLRSAAPIRole(name string) string {
	switch name {
	case "RSA_new":
		return "object-construction"
	case "EVP_PKEY_CTX_new_id", "EVP_PKEY_CTX_new_from_name":
		return "context-construction"
	case "EVP_PKEY_CTX_set_rsa_keygen_bits":
		return "key-configuration-request"
	case "RSA_generate_key_ex", "EVP_RSA_gen":
		return "key-generation-request"
	}
	return ""
}

func openSSLMemberCall(source []byte, start int) bool {
	for start > 0 && (source[start-1] == ' ' || source[start-1] == '\t') {
		start--
	}
	return start > 0 && (source[start-1] == '.' || source[start-1] == ':' || source[start-1] == '>')
}

func openSSLDeclaration(source []byte, start int) bool {
	lineStart := bytes.LastIndexByte(source[:start], '\n') + 1
	prefix := strings.TrimSpace(string(source[lineStart:start]))
	if strings.HasPrefix(prefix, "#") {
		return true
	}
	for _, typ := range []string{"int", "void", "RSA *", "RSA*", "EVP_PKEY *", "EVP_PKEY*", "EVP_PKEY_CTX *", "EVP_PKEY_CTX*"} {
		if prefix == typ || prefix == "static "+typ || prefix == "extern "+typ || prefix == "inline "+typ {
			return true
		}
	}
	return false
}

type openSSLRange struct{ start, end int }

func openSSLArgumentRanges(source []byte, start, end int) ([]openSSLRange, bool) {
	if start == end {
		return nil, true
	}
	var args []openSSLRange
	depth := 0
	var quote byte
	escaped := false
	argStart := start
	for i := start; i < end; i++ {
		b := source[i]
		if quote != 0 {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == quote {
				quote = 0
			}
			continue
		}
		switch b {
		case '\'', '"':
			quote = b
		case '(', '[', '{':
			depth++
			if depth > 128 {
				return nil, false
			}
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return nil, false
			}
		case ',':
			if depth == 0 {
				if len(bytes.TrimSpace(source[argStart:i])) == 0 || len(args) >= 4 {
					return nil, false
				}
				args = append(args, openSSLRange{argStart, i})
				argStart = i + 1
			}
		}
	}
	if quote != 0 || depth != 0 || len(bytes.TrimSpace(source[argStart:end])) == 0 || len(args) >= 4 {
		return nil, false
	}
	return append(args, openSSLRange{argStart, end}), true
}

func openSSLArityAndSelector(name string, source []byte, args []openSSLRange) bool {
	selectArg := func(index int, expected string) bool {
		return index < len(args) && bytes.Equal(bytes.TrimSpace(source[args[index].start:args[index].end]), []byte(expected))
	}
	switch name {
	case "RSA_new":
		return len(args) == 0
	case "RSA_generate_key_ex":
		return len(args) == 4
	case "EVP_RSA_gen":
		return len(args) == 1
	case "EVP_PKEY_CTX_new_id":
		return len(args) == 2 && selectArg(0, "EVP_PKEY_RSA")
	case "EVP_PKEY_CTX_new_from_name":
		return len(args) == 3 && selectArg(1, `"RSA"`)
	case "EVP_PKEY_CTX_set_rsa_keygen_bits":
		return len(args) == 2
	}
	return false
}

func (a *openSSLRSAAnalyzer) Analyze(line int, raw string) Line {
	if a.failed {
		return Line{Number: line, Detector: "openssl-unverified-v1", Kind: "syntax-filtered"}
	}
	l := a.base.Analyze(line, raw)
	l.Facts = append(append([]string(nil), l.Facts...), a.facts[line]...)
	return l
}

func (a *openSSLRSAAnalyzer) BudgetExceeded() bool { return a.failed }

func (a *openSSLRSAAnalyzer) DetectorForRule(line int, rule string) string {
	name := a.base.Analyze(line, "").Detector
	if rule != cryptodb.OpenSSLRSASourceRule {
		return name
	}
	switch name {
	case "c-tree-sitter-v1":
		return "c-tree-sitter-v2"
	case "cpp-tree-sitter-v1":
		return "cpp-tree-sitter-v2"
	case "c-family-lexical-v2":
		return "c-family-lexical-v2"
	}
	return "openssl-unverified-v1"
}

func (a *openSSLRSAAnalyzer) AllowsRule(line int, rule string) bool {
	if a.failed {
		return false
	}
	if rule == cryptodb.OpenSSLRSASourceRule {
		return len(a.facts[line]) > 0
	}
	if f, ok := a.base.(RuleFilter); ok {
		return f.AllowsRule(line, rule)
	}
	return true
}

func (a *openSSLRSAAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	if a.failed {
		return nil, true
	}
	if rule == cryptodb.OpenSSLRSASourceRule {
		return append([]string(nil), a.facts[line]...), true
	}
	if rule == "rsa" && len(a.replaced[line]) > 0 {
		var retained []string
		for _, fact := range a.base.Analyze(line, "").Facts {
			retained = append(retained, maskSelectedOpenSSLCalls(fact, a.replaced[line]))
		}
		return retained, true
	}
	if f, ok := a.base.(RuleFilter); ok {
		return f.RuleFacts(line, rule)
	}
	return nil, false
}

func maskSelectedOpenSSLCalls(fact string, selected map[string]bool) string {
	for method := range selected {
		needle := method + "("
		for from := 0; from < len(fact); {
			at := strings.Index(fact[from:], needle)
			if at < 0 {
				break
			}
			at += from
			if at > 0 && (jsIdentifierPart(fact[at-1]) || fact[at-1] == '.' || fact[at-1] == ':') {
				from = at + len(needle)
				continue
			}
			end, ok := balancedCallEnd([]byte(fact), at+len(method))
			if !ok {
				break
			}
			fact = fact[:at] + "<opaque-openssl-source>" + fact[end:]
			from = at + len("<opaque-openssl-source>")
		}
	}
	return fact
}

func redactOpenSSLFactStrings(fact string) string {
	return cStringLiteral.ReplaceAllStringFunc(fact, func(literal string) string {
		value, err := strconv.Unquote(literal)
		if err == nil && safeCryptoLiteral(value) {
			return literal
		}
		return `"<redacted>"`
	})
}
