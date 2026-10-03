package detector

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
)

// Java factory inventory is deliberately not algorithm or runtime-use proof.
// Admission is shared by native and lexical parsers, with file-wide conflict
// closure rather than an invented compiler scope model. Only reviewed public
// selectors/requests survive; original arguments and identifiers never do.
type javaFactoryAnalyzer struct {
	base   Analyzer
	facts  map[int]map[string][]string
	traced map[int]bool
}

var javaFactoryShadow = regexp.MustCompile(`\b[A-Za-z_$][A-Za-z0-9_$.]*(?:\s*\[\s*\])?\s+(Mac|KeyGenerator|javax)\s*(?:[=,;:)\[]|\()`)
var javaFactoryTypeParameter = regexp.MustCompile(`(?:<|,)\s*(Mac|KeyGenerator|javax)\s*(?:>|,|extends\b)`)
var javaFactoryShadowValue = regexp.MustCompile(`(?:^|[\s,(])(Mac|KeyGenerator|javax)\s*(?:=|;|,|\)|\[|->)`)
var javaFactoryOwnPackage = regexp.MustCompile(`\bpackage\s+javax\s*\.\s*crypto\s*;`)

func withJavaFactories(base Analyzer, source []byte) Analyzer {
	a := &javaFactoryAnalyzer{base: base, facts: map[int]map[string][]string{}, traced: map[int]bool{}}
	if len(source) > 2*1024*1024 || strings.Contains(string(source), `\u`) {
		return fallbackAnalyzer{} // Unicode preprocessing requires a separately reviewed parser.
	}
	safe, ok := sanitizeCStyle(source)
	if !ok {
		return fallbackAnalyzer{}
	}
	masked := maskJavaStrings(safe)
	if !javaFactoryDelimiters(masked) {
		return fallbackAnalyzer{}
	}
	var configuration *javaConfiguration
	imports := javaCryptoImports(masked)
	conflicts := localCryptoTypes(".java", masked)
	for _, re := range []*regexp.Regexp{javaFactoryShadow, javaFactoryTypeParameter, javaFactoryShadowValue} {
		for _, m := range re.FindAllSubmatch(masked, -1) {
			conflicts[string(m[1])] = true
		}
	}
	for _, m := range localTypeDeclaration.FindAllSubmatch(masked, -1) {
		if string(m[1]) == "javax" {
			conflicts["javax"] = true
		}
	}
	spans := cStyleCallStart.FindAllIndex(masked, 1025)
	if len(spans) > 1024 {
		return fallbackAnalyzer{}
	}
	for _, span := range spans {
		callee := spaceAroundDot.ReplaceAllString(strings.TrimSpace(string(masked[span[0]:span[1]-1])), ".")
		parts := strings.Split(callee, ".")
		if len(parts) < 2 || parts[len(parts)-1] != "getInstance" {
			continue
		}
		typ := parts[len(parts)-2]
		if typ != "Mac" && typ != "KeyGenerator" {
			continue
		}
		if len(parts) == 2 {
			if !imports[typ] || conflicts[typ] {
				continue
			}
		} else if callee != "javax.crypto."+typ+".getInstance" || conflicts["javax"] ||
			javaFactoryOwnPackage.Match(masked) && conflicts[typ] {
			continue
		}
		if configuration == nil {
			var valid bool
			configuration, valid = newJavaConfiguration(safe)
			if !valid {
				return fallbackAnalyzer{}
			}
		}
		end, valid := configuration.factoryEnd(span[0])
		if !valid {
			continue
		}
		if end-span[0] > 16*1024 {
			return fallbackAnalyzer{}
		}
		if strings.TrimSpace(string(safe[span[1]:end-1])) == "" {
			continue
		}
		rule, fact := "java-mac-factory", "Mac.getInstance(<unresolved>); factory-observation"
		algorithm, bits, traced := configuration.factoryArguments(span[0], end)
		if typ == "KeyGenerator" {
			rule, fact = "java-key-generator-factory", "KeyGenerator.getInstance(<unresolved>); factory-observation"
			if javaPublicSelector(algorithm) {
				fact = "KeyGenerator.getInstance(<configured>); factory-observation"
				fact += "; configured-algorithm=" + algorithm
			}
			if bits > 0 {
				fact += "; configured-key-size-bits=" + strconv.Itoa(bits)
			}
		} else {
			// Preserve only reviewed selectors from literals or the closed local
			// configuration reader, never arbitrary variable/nested expressions.
			for _, literal := range []string{"HmacMD5", "HmacSHA1", "HmacSHA256", "HmacSHA384", "HmacSHA512"} {
				if algorithm == literal {
					rule, fact = "hmac", `Mac.getInstance("`+literal+`"); factory-observation`
					if traced {
						fact += "; parameter-provenance=bounded-java-configuration-v1"
					}
					break
				}
			}
		}
		line := 1 + bytes.Count(safe[:span[0]], []byte{'\n'})
		if traced {
			a.traced[line] = true
		}
		if a.facts[line] == nil {
			a.facts[line] = map[string][]string{}
		}
		a.facts[line][rule] = appendUnique(a.facts[line][rule], fact)
	}
	return a
}

func javaFactoryDelimiters(source []byte) bool {
	stack := make([]byte, 0, 32)
	for _, b := range source {
		switch b {
		case '(', '[', '{':
			if len(stack) == 256 {
				return false
			}
			stack = append(stack, b)
		case ')', ']', '}':
			if len(stack) == 0 {
				return false
			}
			open := stack[len(stack)-1]
			if b == ')' && open != '(' || b == ']' && open != '[' || b == '}' && open != '{' {
				return false
			}
			stack = stack[:len(stack)-1]
		}
	}
	return len(stack) == 0
}

func (a *javaFactoryAnalyzer) Analyze(line int, raw string) Line {
	l := a.base.Analyze(line, raw)
	l.Detector = strings.TrimSuffix(l.Detector, "-v2") + "-v4"
	if a.traced[line] {
		l.Confidence = "MEDIUM"
	}
	clean := []string{}
	for _, fact := range l.Facts {
		// Factory arguments must not leak through another rule on the same line
		// or through an enclosing call fact. Other independently parsed calls remain.
		if strings.Contains(fact, "Mac.getInstance") || strings.Contains(fact, "KeyGenerator.getInstance") {
			continue
		}
		clean = append(clean, fact)
	}
	for _, rule := range []string{"java-mac-factory", "java-key-generator-factory", "hmac"} {
		clean = appendUnique(clean, a.facts[line][rule]...)
	}
	l.Facts, l.Searchable = clean, strings.Join(clean, " ")
	if len(a.facts[line]) > 0 {
		l.Kind = "code"
	}
	return l
}

func (a *javaFactoryAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	switch rule {
	case "java-mac-factory", "java-key-generator-factory":
		return append([]string(nil), a.facts[line][rule]...), true
	default:
		if rule == "hmac" {
			return append([]string(nil), a.facts[line]["hmac"]...), true
		}
		l := a.Analyze(line, "")
		facts := []string{}
		for _, fact := range l.Facts {
			if strings.Contains(fact, "factory-observation") {
				continue
			}
			facts = append(facts, fact)
		}
		return facts, true
	}
}

func (a *javaFactoryAnalyzer) AllowsRule(line int, rule string) bool {
	facts, _ := a.RuleFacts(line, rule)
	return len(facts) > 0
}
