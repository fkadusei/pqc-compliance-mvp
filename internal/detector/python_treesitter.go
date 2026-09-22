//go:build cgo

package detector

import (
	"strings"

	tree_sitter "github.com/tree-sitter/go-tree-sitter"
	tree_sitter_python "github.com/tree-sitter/tree-sitter-python/bindings/go"
)

const maxPythonCallFacts = 512

// newNativePythonAnalyzer uses the same module-backed parser on every cgo
// platform. It never imports or executes the inspected Python source.
func newNativePythonAnalyzer(source []byte) (Analyzer, bool) {
	if len(source) == 0 || len(source) > 2*1024*1024 {
		return nil, false
	}
	parser := tree_sitter.NewParser()
	if parser == nil {
		return nil, false
	}
	defer parser.Close()
	if parser.SetLanguage(tree_sitter.NewLanguage(tree_sitter_python.Language())) != nil {
		return nil, false
	}
	parser.SetTimeoutMicros(nativeParseBudgetMicros(len(source)))
	tree := parser.Parse(source, nil)
	if tree == nil {
		return nil, false
	}
	defer tree.Close()
	root := tree.RootNode()
	if root == nil || root.HasError() || root.DescendantCount() > maxNativeSyntaxNodes {
		return nil, false
	}
	filtered := append([]byte(nil), source...)
	type span struct{ start, end, line int }
	var calls []span
	stack := []*tree_sitter.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node.Kind() == "comment" || pythonStandaloneString(node) {
			blankNativeNode(filtered, node)
			continue
		}
		if node.Kind() == "call" {
			start, end := int(node.StartByte()), int(node.EndByte())
			if start < 0 || start >= end || end > len(source) || end-start > maxNativeCallBytes || len(calls) >= maxPythonCallFacts {
				return nil, false
			}
			calls = append(calls, span{start, end, int(node.StartPosition().Row) + 1})
		}
		for index := node.ChildCount(); index > 0; index-- {
			if child := node.Child(index - 1); child != nil {
				stack = append(stack, child)
			}
		}
	}
	aliases := pythonAliases(string(filtered))
	facts := map[int][]string{}
	for _, call := range calls {
		fact := strings.Join(strings.Fields(string(filtered[call.start:call.end])), " ")
		if canonical := canonicalFacts(fact, aliases); len(canonical) > 0 {
			fact = canonical[0]
		}
		facts[call.line] = appendUnique(facts[call.line], fact)
	}
	return &treeSitterPythonAnalyzer{lines: strings.Split(string(filtered), "\n"), aliases: aliases, callFacts: facts}, true
}

func pythonStandaloneString(node *tree_sitter.Node) bool {
	if node.Kind() != "expression_statement" || node.NamedChildCount() != 1 {
		return false
	}
	child := node.NamedChild(0)
	return child != nil && child.Kind() == "string"
}
