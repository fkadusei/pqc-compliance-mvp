//go:build cgo

package detector

import (
	"bytes"
	"strconv"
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
	type span struct {
		start, end, line int
		functionEnd      int
		identifier       string
		arguments        string
	}
	var calls []span
	var callNodes []*tree_sitter.Node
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
			call := span{start: start, end: end, line: int(node.StartPosition().Row) + 1}
			if function := node.ChildByFieldName("function"); function != nil && function.Kind() == "identifier" {
				call.identifier = nativeNodeText(function, source)
				call.functionEnd = int(function.EndByte())
				call.arguments = pythonDirectArguments(node.ChildByFieldName("arguments"), source)
			}
			calls = append(calls, call)
			callNodes = append(callNodes, node)
		}
		for index := node.ChildCount(); index > 0; index-- {
			if child := node.Child(index - 1); child != nil {
				stack = append(stack, child)
			}
		}
	}
	aliases := pythonAliases(string(filtered))
	directImports := pythonDirectImports(root, source)
	facts := map[int][]string{}
	directFacts := map[int]map[string][]string{}
	callsPerLine := map[int]int{}
	for _, call := range calls {
		callsPerLine[call.line]++
	}
	for _, call := range calls {
		fact := strings.Join(strings.Fields(string(filtered[call.start:call.end])), " ")
		if canonical := canonicalFacts(fact, aliases); len(canonical) > 0 {
			fact = canonical[0]
		}
		if binding, ok := directImports[call.identifier]; ok && call.start >= binding.after && call.functionEnd > call.start && call.functionEnd <= call.end {
			fact = binding.target + call.arguments
			if callsPerLine[call.line] > 1 {
				fact = binding.target + "(UNKNOWN)"
			}
			rule := "rsa"
			if strings.HasPrefix(binding.target, "ec.") {
				rule = "ecc"
			}
			if directFacts[call.line] == nil {
				directFacts[call.line] = map[string][]string{}
			}
			directFacts[call.line][rule] = appendUnique(directFacts[call.line][rule], fact)
		}
		facts[call.line] = appendUnique(facts[call.line], fact)
	}
	for line, values := range pythonWrapperFacts(root, source, callNodes, directImports) {
		if directFacts[line] == nil {
			directFacts[line] = map[string][]string{}
		}
		directFacts[line]["rsa"] = values
	}
	return &treeSitterPythonAnalyzer{lines: strings.Split(string(filtered), "\n"), aliases: aliases, callFacts: facts, directRuleFacts: directFacts}, true
}

// Preserve only reviewed integer keyword arguments. Nested calls, strings,
// positional arguments and expressions cannot supply an invented key size.
func pythonDirectArguments(args *tree_sitter.Node, source []byte) string {
	if args == nil {
		return "()"
	}
	var values []string
	for i := uint(0); i < args.NamedChildCount(); i++ {
		arg := args.NamedChild(i)
		value := "UNKNOWN"
		if arg.Kind() == "keyword_argument" {
			name := nativeNodeText(arg.ChildByFieldName("name"), source)
			node := arg.ChildByFieldName("value")
			if name == "key_size" && node != nil && node.Kind() == "integer" {
				if n, err := strconv.ParseInt(strings.ReplaceAll(nativeNodeText(node, source), "_", ""), 0, 64); err == nil && n >= 100 && n <= 65536 {
					value = strconv.FormatInt(n, 10)
				}
			}
			if name == "key_size" || name == "public_exponent" || name == "curve" {
				value = name + "=" + value
			}
		}
		values = append(values, value)
	}
	return "(" + strings.Join(values, ", ") + ")"
}

type pythonDirectBinding struct {
	target string
	after  int
}

// Deliberately conservative file-wide binding check. Only module-level exact
// imports qualify; any non-call use of a bound identifier closes its expansion.
// This is static syntax attribution, not a guarantee against runtime patching.
func pythonDirectImports(root *tree_sitter.Node, source []byte) map[string]pythonDirectBinding {
	if !bytes.Contains(source, []byte("generate_private_key")) {
		return nil
	}
	bindings := map[string]pythonDirectBinding{}
	blocked := map[string]bool{}
	type interval struct{ start, end uint }
	var recognized []interval
	for i := uint(0); i < root.NamedChildCount(); i++ {
		node := root.NamedChild(i)
		if node.Kind() != "import_from_statement" {
			continue
		}
		module := nativeNodeText(node.ChildByFieldName("module_name"), source)
		prefix := ""
		switch module {
		case "cryptography.hazmat.primitives.asymmetric.rsa":
			prefix = "rsa"
		case "cryptography.hazmat.primitives.asymmetric.ec":
			prefix = "ec"
		}
		if prefix == "" {
			continue
		}
		for j := uint(0); j < node.NamedChildCount(); j++ {
			item := node.NamedChild(j)
			name, alias := nativeNodeText(item, source), ""
			if item.Kind() == "aliased_import" {
				name = nativeNodeText(item.ChildByFieldName("name"), source)
				alias = nativeNodeText(item.ChildByFieldName("alias"), source)
			}
			if name != "generate_private_key" {
				continue
			}
			if alias == "" {
				alias = name
			}
			if _, exists := bindings[alias]; exists {
				blocked[alias] = true
			}
			bindings[alias] = pythonDirectBinding{target: prefix + ".generate_private_key", after: int(node.EndByte())}
			recognized = append(recognized, interval{item.StartByte(), item.EndByte()})
			if len(recognized) > 64 {
				return map[string]pythonDirectBinding{}
			}
		}
	}
	if len(bindings) == 0 {
		return bindings
	}
	stack := []*tree_sitter.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node.Kind() == "wildcard_import" {
			return map[string]pythonDirectBinding{}
		}
		if node.Kind() == "call" {
			callee := nativeNodeText(node.ChildByFieldName("function"), source)
			if index := strings.LastIndex(callee, "."); index >= 0 {
				callee = callee[index+1:]
			}
			switch callee {
			case "exec", "eval", "globals", "locals", "vars", "setattr", "delattr", "__import__":
				return map[string]pythonDirectBinding{}
			}
		}
		if node.Kind() == "identifier" {
			name := nativeNodeText(node, source)
			switch name {
			case "exec", "eval", "globals", "locals", "vars", "setattr", "delattr", "__import__", "__dict__", "__globals__":
				return map[string]pythonDirectBinding{}
			}
			if _, exists := bindings[name]; exists {
				inImport := false
				for _, span := range recognized {
					if node.StartByte() >= span.start && node.EndByte() <= span.end {
						inImport = true
						break
					}
				}
				parent := node.Parent()
				isCall := parent != nil && parent.Kind() == "call" && parent.ChildByFieldName("function") != nil && parent.ChildByFieldName("function").StartByte() == node.StartByte()
				if !inImport && !isCall {
					blocked[name] = true
				}
			}
		}
		for i := uint(0); i < node.NamedChildCount(); i++ {
			stack = append(stack, node.NamedChild(i))
		}
	}
	for name := range blocked {
		delete(bindings, name)
	}
	return bindings
}

func pythonStandaloneString(node *tree_sitter.Node) bool {
	if node.Kind() != "expression_statement" || node.NamedChildCount() != 1 {
		return false
	}
	child := node.NamedChild(0)
	return child != nil && child.Kind() == "string"
}
