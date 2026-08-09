package detector

import (
	"regexp"
	"strings"
)

type cStyleAnalyzer struct {
	lines    []string
	facts    map[int][]string
	detector string
}

func newCStyleAnalyzer(extension string, source []byte) (Analyzer, bool) {
	if len(source) == 0 {
		return nil, false
	}
	sanitized, ok := sanitizeCStyle(source)
	if !ok {
		return nil, false
	}
	aliases := map[string]string{}
	detector := "javascript-lexical-v1"
	switch extension {
	case ".java":
		detector = "java-lexical-v1"
		aliases = javaAliases(string(sanitized))
	case ".js", ".ts":
		aliases = javaScriptAliases(string(sanitized))
	case ".cs":
		detector = "csharp-lexical-v1"
	case ".rs":
		detector = "rust-lexical-v1"
	default:
		detector = "c-family-lexical-v1"
	}
	return &cStyleAnalyzer{lines: strings.Split(string(sanitized), "\n"), facts: extractCStyleCallFacts(sanitized, aliases), detector: detector}, true
}

func (a *cStyleAnalyzer) Analyze(number int, raw string) Line {
	searchable := raw
	if number > 0 && number <= len(a.lines) {
		searchable = a.lines[number-1]
	}
	kind := "code"
	if strings.TrimSpace(searchable) == "" {
		searchable = ""
		kind = "syntax-filtered"
	}
	return Line{Number: number, Raw: raw, Searchable: searchable, Kind: kind, Confidence: "MEDIUM", Detector: a.detector, Facts: a.facts[number]}
}

func sanitizeCStyle(source []byte) ([]byte, bool) {
	out := append([]byte(nil), source...)
	const (
		code = iota
		lineComment
		blockComment
		singleQuote
		doubleQuote
		templateQuote
	)
	state := code
	escaped := false
	for i := 0; i < len(source); i++ {
		b := source[i]
		switch state {
		case code:
			if b == '/' && i+1 < len(source) && source[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = lineComment
			} else if b == '/' && i+1 < len(source) && source[i+1] == '*' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = blockComment
			} else if b == '\'' {
				state = singleQuote
			} else if b == '"' {
				state = doubleQuote
			} else if b == '`' {
				state = templateQuote
			}
		case lineComment:
			if b == '\n' || b == '\r' {
				state = code
			} else {
				out[i] = ' '
			}
		case blockComment:
			if b == '*' && i+1 < len(source) && source[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = code
			} else if b != '\n' && b != '\r' {
				out[i] = ' '
			}
		case singleQuote, doubleQuote, templateQuote:
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if (state == singleQuote && b == '\'') || (state == doubleQuote && b == '"') || (state == templateQuote && b == '`') {
				state = code
			}
		}
	}
	return out, state != blockComment && state != singleQuote && state != doubleQuote && state != templateQuote
}

var cStyleCallStart = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*\s*\(`)

func extractCStyleCallFacts(source []byte, aliases map[string]string) map[int][]string {
	facts := map[int][]string{}
	for _, span := range cStyleCallStart.FindAllIndex(source, -1) {
		start := span[0]
		end, ok := balancedCallEnd(source, span[1]-1)
		if !ok || end-start > 16*1024 {
			continue
		}
		fact := strings.Join(strings.Fields(string(source[start:end])), " ")
		for alias, target := range aliases {
			re := regexp.MustCompile(`\b` + regexp.QuoteMeta(alias) + `\b`)
			fact = re.ReplaceAllString(fact, target)
		}
		fact = regexp.MustCompile(`\(\s+`).ReplaceAllString(fact, "(")
		fact = regexp.MustCompile(`\s+\)`).ReplaceAllString(fact, ")")
		fact = regexp.MustCompile(`\s*\.\s*`).ReplaceAllString(fact, ".")
		line := 1 + strings.Count(string(source[:start]), "\n")
		facts[line] = appendUnique(facts[line], fact)
	}
	return facts
}

func balancedCallEnd(source []byte, open int) (int, bool) {
	depth := 0
	var quote byte
	escaped := false
	for i := open; i < len(source); i++ {
		b := source[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
			} else if b == quote {
				quote = 0
			}
			continue
		}
		if b == '\'' || b == '"' || b == '`' {
			quote = b
			continue
		}
		if b == '(' {
			depth++
		} else if b == ')' {
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

func javaAliases(source string) map[string]string {
	aliases := map[string]string{}
	re := regexp.MustCompile(`(?m)^\s*import\s+static\s+[A-Za-z0-9_.]+\.([A-Za-z_$][A-Za-z0-9_$]*)\.([A-Za-z_$][A-Za-z0-9_$]*)\s*;`)
	for _, match := range re.FindAllStringSubmatch(source, -1) {
		aliases[match[2]] = match[1] + "." + match[2]
	}
	return aliases
}

func javaScriptAliases(source string) map[string]string {
	aliases := map[string]string{}
	defaultImport := regexp.MustCompile(`(?m)\bimport\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+["'](?:node:)?crypto["']`)
	requireImport := regexp.MustCompile(`(?m)\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*["'](?:node:)?crypto["']\s*\)`)
	namedImports := regexp.MustCompile(`(?ms)\bimport\s*\{([^}]*)\}\s*from\s*["'](?:node:)?crypto["']`)
	namedAlias := regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	for _, re := range []*regexp.Regexp{defaultImport, requireImport} {
		for _, match := range re.FindAllStringSubmatch(source, -1) {
			aliases[match[1]] = "crypto"
		}
	}
	for _, block := range namedImports.FindAllStringSubmatch(source, -1) {
		for _, match := range namedAlias.FindAllStringSubmatch(block[1], -1) {
			aliases[match[2]] = "crypto." + match[1]
		}
	}
	return aliases
}
