package detector

import (
	"path/filepath"
	"regexp"
	"strings"
)

type Line struct {
	Number     int
	Raw        string
	Searchable string
	Kind       string
	Confidence string
	Detector   string
	Facts      []string
}

type Analyzer interface {
	Analyze(number int, raw string) Line
}

// AnalysisBudget reports bounded semantic work that could not be completed.
// Collectors must close coverage, not claim a successful fully inspected file.
type AnalysisBudget interface{ BudgetExceeded() bool }

// RuleFilter lets a semantic analyzer reject lexical attribution it can disprove.
// Absence of this interface preserves the explicitly labelled fallback behavior.
type RuleFilter interface {
	AllowsRule(line int, ruleID string) bool
	RuleFacts(line int, ruleID string) ([]string, bool)
}

// RuleDetector lets a semantic analyzer version only a rule interpretation it
// changed, preserving collector identities for unrelated observations.
type RuleDetector interface {
	DetectorForRule(line int, ruleID string) string
}

// ConstructionFilter keeps per-call construction separate from operations even
// when both share the same line and primitive rule.
type ConstructionFilter interface {
	ConstructionFacts(line int, ruleID string) []string
}

func ForPath(path string) Analyzer { return ForSource(path, nil) }

func ForSource(path string, source []byte) Analyzer {
	if ext := strings.ToLower(filepath.Ext(path)); openSSLSourceExtension(ext) {
		return withOpenSSLRSA(path, source)
	} else if ext == ".js" || ext == ".jsx" || ext == ".ts" || ext == ".tsx" {
		return withJavaScriptWebCrypto(path, source)
	}
	return forSourceBase(path, source)
}

func forSourceBase(path string, source []byte) Analyzer {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".py" {
		if analyzer, ok := newNativePythonAnalyzer(source); ok {
			return analyzer
		}
		if len(source) > 0 {
			lines, ok := maskPythonSource(source)
			if !ok {
				return pythonUnverifiedAnalyzer{}
			}
			return &pythonAnalyzer{lines: lines, aliases: pythonAliases(strings.Join(lines, "\n"))}
		}
		return &pythonAnalyzer{}
	}
	if ext == ".go" {
		if analyzer, ok := newGoASTAnalyzer(source); ok {
			return analyzer
		}
	}
	if nativeCStyleExtension(ext) {
		if analyzer, ok := newNativeCStyleAnalyzer(ext, source); ok {
			if ext == ".java" {
				return withJavaFactories(analyzer, source)
			}
			if ext == ".cs" {
				return withCSharpInventory(withCSharpHMAC(analyzer, source))
			}
			return analyzer
		}
	}
	if cStyleExtension(ext) {
		if analyzer, ok := newCStyleAnalyzer(ext, source); ok {
			if ext == ".java" {
				return withJavaFactories(analyzer, source)
			}
			if ext == ".cs" {
				return withCSharpInventory(withCSharpHMAC(analyzer, source))
			}
			return analyzer
		}
	}
	if lineCommentExtension(ext) {
		if analyzer, ok := newLineCommentAnalyzer(ext, source); ok {
			return analyzer
		}
	}
	return fallbackAnalyzer{}
}

func cStyleExtension(ext string) bool {
	switch ext {
	case ".java", ".js", ".jsx", ".ts", ".tsx", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".rs":
		return true
	default:
		return false
	}
}

func nativeCStyleExtension(ext string) bool {
	switch ext {
	case ".java", ".js", ".jsx", ".ts", ".tsx", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs":
		return true
	default:
		return false
	}
}

func lineCommentExtension(ext string) bool {
	switch ext {
	case ".conf", ".cnf", ".yaml", ".yml", ".toml", ".ini", ".properties", ".sh", ".rb":
		return true
	default:
		return false
	}
}

type treeSitterPythonAnalyzer struct {
	lines           []string
	aliases         map[string]string
	callFacts       map[int][]string
	directRuleFacts map[int]map[string][]string
}

func (a *treeSitterPythonAnalyzer) AllowsRule(line int, rule string) bool {
	facts, restricted := a.directRuleFacts[line][rule]
	return !restricted || len(facts) > 0
}
func (a *treeSitterPythonAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	facts, restricted := a.directRuleFacts[line][rule]
	return append([]string(nil), facts...), restricted
}

func (a *treeSitterPythonAnalyzer) Analyze(number int, raw string) Line {
	searchable := raw
	if number > 0 && number <= len(a.lines) {
		searchable = a.lines[number-1]
	}
	kind := "code"
	if strings.TrimSpace(searchable) == "" {
		kind = "syntax-filtered"
		searchable = ""
	}
	facts := canonicalFacts(searchable, a.aliases)
	facts = appendUnique(facts, a.callFacts[number]...)
	return Line{Number: number, Raw: raw, Searchable: searchable, Kind: kind, Confidence: "HIGH", Detector: "python-tree-sitter-v4", Facts: facts}
}

func appendUnique(existing []string, values ...string) []string {
	seen := map[string]bool{}
	for _, v := range existing {
		seen[v] = true
	}
	for _, v := range values {
		if v != "" && !seen[v] {
			existing = append(existing, v)
			seen[v] = true
		}
	}
	return existing
}

func canonicalFacts(searchable string, aliases map[string]string) []string {
	if searchable == "" {
		return nil
	}
	canonical := searchable
	for alias, target := range aliases {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(alias) + `\s*\.`)
		canonical = re.ReplaceAllString(canonical, target+".")
	}
	if canonical != searchable {
		return []string{strings.TrimSpace(canonical)}
	}
	return nil
}

func pythonAliases(source string) map[string]string {
	aliases := map[string]string{}
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?m)^\s*from\s+[A-Za-z0-9_.]+\s+import\s+(rsa|ec|padding|x25519)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)`),
		regexp.MustCompile(`(?m)^\s*import\s+[A-Za-z0-9_.]+\.(rsa|ec|padding|x25519)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)`),
	}
	for _, re := range patterns {
		for _, match := range re.FindAllStringSubmatch(source, -1) {
			aliases[match[2]] = match[1]
		}
	}
	return aliases
}

type fallbackAnalyzer struct{}

// UnverifiedPatternFallback reports the raw-text analyzer used when structured
// and lexical parsing could not safely prepare a source file. Repository
// collectors must not count this as completed Java/C# source inspection.
func UnverifiedPatternFallback(analyzer Analyzer) bool {
	_, ok := analyzer.(fallbackAnalyzer)
	return ok
}

func (fallbackAnalyzer) Analyze(number int, raw string) Line {
	return Line{Number: number, Raw: raw, Searchable: raw, Kind: "text", Confidence: "MEDIUM", Detector: "pattern-fallback"}
}

type pythonAnalyzer struct {
	quote   pythonQuoteState
	lines   []string
	aliases map[string]string
}

func (a *pythonAnalyzer) Analyze(number int, raw string) Line {
	line := Line{Number: number, Raw: raw, Kind: "code", Confidence: "HIGH", Detector: "python-lexical-v2"}
	if a.lines != nil {
		if number < 1 || number > len(a.lines) {
			line.Kind = "syntax-filtered"
			return line
		}
		line.Searchable = a.lines[number-1]
	} else {
		searchable, hadString, ok := maskPythonLine(raw, &a.quote)
		if !ok {
			return pythonUnverifiedAnalyzer{}.Analyze(number, raw)
		}
		line.Searchable = searchable
		if strings.TrimSpace(searchable) == "" && hadString {
			line.Kind = "docstring"
		}
	}
	line.Facts = canonicalFacts(line.Searchable, a.aliases)
	if strings.TrimSpace(line.Searchable) == "" {
		line.Searchable = ""
		if line.Kind == "code" {
			if strings.HasPrefix(strings.TrimSpace(raw), "#") {
				line.Kind = "comment"
			} else {
				line.Kind = "syntax-filtered"
			}
		}
	}
	return line
}

// An unbalanced or ambiguous lexical Python string cannot be promoted to
// complete source evidence after native parsing is unavailable.
type pythonUnverifiedAnalyzer struct{}

func (pythonUnverifiedAnalyzer) BudgetExceeded() bool { return true }
func (pythonUnverifiedAnalyzer) Analyze(number int, raw string) Line {
	return Line{Number: number, Raw: raw, Kind: "syntax-filtered", Detector: "python-unverified-v1"}
}
