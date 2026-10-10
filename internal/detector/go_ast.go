package detector

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strconv"
	"strings"
)

type goASTAnalyzer struct {
	lines          []string
	facts          map[int][]string
	primitiveCalls map[int]map[string][]string
	rsaSignatures  map[int][]string
	sourceCalls    map[int]map[string][]string
	budgetExceeded bool
}

func newGoASTAnalyzer(source []byte) (Analyzer, bool) {
	if len(source) == 0 {
		return nil, false
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "source.go", source, parser.ParseComments)
	if err != nil {
		return nil, false
	}
	sanitized := append([]byte(nil), source...)
	for _, group := range file.Comments {
		for _, comment := range group.List {
			start := fset.Position(comment.Pos()).Offset
			end := fset.Position(comment.End()).Offset
			if start < 0 || end > len(sanitized) {
				continue
			}
			for i := start; i < end; i++ {
				if sanitized[i] != '\n' && sanitized[i] != '\r' {
					sanitized[i] = ' '
				}
			}
		}
	}
	aliases := map[string]string{}
	importPaths := map[string]string{}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		parts := strings.Split(path, "/")
		target := parts[len(parts)-1]
		if path == "crypto/rand" || path == "math/rand" {
			target = path
		}
		alias := parts[len(parts)-1]
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		if alias != "_" && alias != "." {
			aliases[alias] = target
			if _, duplicate := importPaths[alias]; duplicate {
				importPaths[alias] = ""
			} else {
				importPaths[alias] = path
			}
		}
	}
	facts := map[int][]string{}
	primitiveCalls := map[int]map[string][]string{}
	rsaSignatures := map[int][]string{}
	sourceCalls := map[int]map[string][]string{}
	rsaCount := 0
	sourceCount := 0
	budgetExceeded := false
	ctrLinks := goCTRLinkedUses(file, importPaths)
	opaqueCalls := goOpaqueCalls(file, importPaths, ctrLinks)
	mask := func(node ast.Node) {
		start, end := fset.Position(node.Pos()).Offset, fset.Position(node.End()).Offset
		if start < 0 || end > len(sanitized) {
			return
		}
		for i := start; i < end; i++ {
			if sanitized[i] != '\n' && sanitized[i] != '\r' {
				sanitized[i] = ' '
			}
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		line := fset.Position(call.Pos()).Line
		if method := goRSASignatureMethod(call, importPaths); method != "" {
			mask(call)
			rsaCount++
			if rsaCount > 1024 {
				budgetExceeded = true
				return false
			}
			fact := goRSASignatureFact(call, method, importPaths)
			rsaSignatures[line] = append(rsaSignatures[line], fact)
			facts[line] = append(facts[line], fact)
			return false // All key/digest/signature bodies and nested argument calls remain opaque.
		}
		rule, fact := goSourceCall(call, importPaths)
		if rule == "" {
			rule, fact = goResticSourceCall(call, importPaths)
		}
		if rule == "" {
			if fact = goCTRSourceCall(call, importPaths, ctrLinks); fact != "" {
				rule = goCTRSourceRule
			}
		}
		if rule != "" {
			mask(call)
			sourceCount++
			if sourceCount > 1024 {
				budgetExceeded = true
				return false
			}
			if sourceCalls[line] == nil {
				sourceCalls[line] = map[string][]string{}
			}
			sourceCalls[line][rule] = append(sourceCalls[line][rule], fact)
			facts[line] = append(facts[line], fact)
			return false
		}
		if goSourceSensitiveCall(call, importPaths) || goCTRSourceSensitiveCall(call, importPaths, ctrLinks) || goResticSourceSensitiveCall(call, importPaths) {
			mask(call)
			return false
		}
		if opaqueCalls[call] {
			mask(call)
			return true
		} // Do not print enclosing argument bodies either.
		verifiedRule := ""
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
			if receiver, ok := selector.X.(*ast.Ident); ok && receiver.Obj == nil {
				rule := ""
				switch importPaths[receiver.Name] {
				case "crypto/rsa":
					if selector.Sel.Name == "GenerateKey" {
						rule = "rsa"
					}
				case "crypto/dsa":
					if selector.Sel.Name == "GenerateKey" || selector.Sel.Name == "GenerateParameters" {
						rule = "dsa"
					}
				case "crypto/aes":
					if selector.Sel.Name == "NewCipher" {
						rule = "aes-block"
					}
				case "crypto/cipher":
					switch selector.Sel.Name {
					case "NewGCM", "NewGCMWithNonceSize", "NewGCMWithTagSize", "NewGCMWithRandomNonce":
						rule = "gcm-block"
					}
				}
				if rule != "" {
					if primitiveCalls[line] == nil {
						primitiveCalls[line] = map[string][]string{}
					}
					verifiedRule = rule
				}
			}
		}
		var b bytes.Buffer
		if printer.Fprint(&b, fset, call) != nil {
			return true
		}
		fact = b.String()
		for alias, target := range aliases {
			fact = strings.ReplaceAll(fact, alias+".", target+".")
		}
		facts[line] = appendUnique(facts[line], strings.Join(strings.Fields(fact), " "))
		if verifiedRule != "" {
			canonical := *call
			selector := *call.Fun.(*ast.SelectorExpr)
			canonicalPackage := verifiedRule
			if verifiedRule == "aes-block" {
				canonicalPackage = "aes"
			}
			if verifiedRule == "gcm-block" {
				canonicalPackage = "cipher"
			}
			selector.X = &ast.Ident{Name: canonicalPackage, NamePos: selector.X.Pos()}
			canonical.Fun = &selector
			var trusted bytes.Buffer
			if printer.Fprint(&trusted, fset, &canonical) == nil {
				primitiveCalls[line][verifiedRule] = appendUnique(primitiveCalls[line][verifiedRule], strings.Join(strings.Fields(trusted.String()), " "))
			}
		}
		return true
	})
	return &goASTAnalyzer{lines: strings.Split(string(sanitized), "\n"), facts: facts, primitiveCalls: primitiveCalls, rsaSignatures: rsaSignatures, sourceCalls: sourceCalls, budgetExceeded: budgetExceeded}, true
}

func (a *goASTAnalyzer) BudgetExceeded() bool { return a.budgetExceeded }

func (a *goASTAnalyzer) DetectorForRule(line int, ruleID string) string {
	if isGoResticSourceRule(ruleID) && len(a.sourceCalls[line][ruleID]) > 0 {
		return "go-ast-v7"
	}
	if ruleID == goCTRSourceRule && len(a.sourceCalls[line][ruleID]) > 0 {
		return "go-ast-v6"
	}
	if (ruleID == goRandomReadRule || ruleID == goConstantTimeCompareRule) && len(a.sourceCalls[line][ruleID]) > 0 {
		return "go-ast-v5"
	}
	return "go-ast-v4"
}

// AllowsRule bounds these Go primitive rules to verified direct package calls.
// This is not type checking, interprocedural resolution or fallback authority.
func (a *goASTAnalyzer) AllowsRule(line int, ruleID string) bool {
	if isGoResticSourceRule(ruleID) {
		return len(a.sourceCalls[line][ruleID]) > 0
	}
	switch ruleID {
	case "go-rsa-signature":
		return len(a.rsaSignatures[line]) > 0
	case goRandomReadRule, goConstantTimeCompareRule, goCTRSourceRule:
		return len(a.sourceCalls[line][ruleID]) > 0
	case "rsa", "dsa", "aes-block", "gcm-block", "aes-gcm":
		return len(a.primitiveCalls[line][ruleID]) > 0
	default:
		return true
	}
}

func (a *goASTAnalyzer) RuleFacts(line int, ruleID string) ([]string, bool) {
	if isGoResticSourceRule(ruleID) {
		return append([]string(nil), a.sourceCalls[line][ruleID]...), true
	}
	switch ruleID {
	case "go-rsa-signature":
		return append([]string(nil), a.rsaSignatures[line]...), true
	case goRandomReadRule, goConstantTimeCompareRule, goCTRSourceRule:
		return append([]string(nil), a.sourceCalls[line][ruleID]...), true
	case "rsa", "dsa", "aes-block", "gcm-block", "aes-gcm":
		return append([]string(nil), a.primitiveCalls[line][ruleID]...), true
	default:
		return nil, false
	}
}

func (a *goASTAnalyzer) Analyze(number int, raw string) Line {
	searchable := raw
	if number > 0 && number <= len(a.lines) {
		searchable = a.lines[number-1]
	}
	kind := "code"
	if strings.TrimSpace(searchable) == "" {
		searchable = ""
		kind = "syntax-filtered"
	}
	if len(a.facts[number]) > 0 {
		kind = "code"
		if searchable == "" || strings.TrimSpace(searchable) == "" {
			searchable = strings.Join(a.facts[number], " ")
		}
	}
	return Line{Number: number, Raw: searchable, Searchable: searchable, Kind: kind, Confidence: "HIGH", Detector: "go-ast-v4", Facts: a.facts[number]}
}
