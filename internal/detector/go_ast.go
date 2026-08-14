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
	lines []string
	facts map[int][]string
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
		alias := target
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		if alias != "_" && alias != "." {
			aliases[alias] = target
		}
	}
	facts := map[int][]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		var b bytes.Buffer
		if printer.Fprint(&b, fset, call) != nil {
			return true
		}
		fact := b.String()
		for alias, target := range aliases {
			fact = strings.ReplaceAll(fact, alias+".", target+".")
		}
		line := fset.Position(call.Pos()).Line
		facts[line] = appendUnique(facts[line], strings.Join(strings.Fields(fact), " "))
		return true
	})
	return &goASTAnalyzer{lines: strings.Split(string(sanitized), "\n"), facts: facts}, true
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
	return Line{Number: number, Raw: raw, Searchable: searchable, Kind: kind, Confidence: "HIGH", Detector: "go-ast-v1", Facts: a.facts[number]}
}
