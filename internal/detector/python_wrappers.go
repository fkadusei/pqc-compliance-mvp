//go:build cgo

package detector

import (
	"bytes"
	"strconv"
	"strings"

	ts "github.com/tree-sitter/go-tree-sitter"
)

const pythonWrapperProof = "parameter-provenance=single-local-wrapper-literal-v1"

type pythonWrapper struct {
	name, parameter       string
	definition, primitive *ts.Node
}

// This is a one-hop, same-file analysis, not a Python evaluator. Returned facts
// are bounded local-call evidence and must not certify all calls to a wrapper.
func pythonWrapperFacts(root *ts.Node, source []byte, calls []*ts.Node, direct map[string]pythonDirectBinding) map[int][]string {
	out := map[int][]string{}
	if !bytes.Contains(source, []byte("generate_private_key")) {
		return out
	}
	modules := map[string]uint{}
	blocked := map[string]bool{}
	imports := map[uint]bool{}
	importCount := 0
	lineCounts := map[int]int{}
	for _, c := range calls {
		lineCounts[int(c.StartPosition().Row)+1]++
	}
	for i := uint(0); i < root.NamedChildCount(); i++ {
		n := root.NamedChild(i)
		if n.Kind() != "import_from_statement" || nativeNodeText(n.ChildByFieldName("module_name"), source) != "cryptography.hazmat.primitives.asymmetric" {
			continue
		}
		for j := uint(0); j < n.NamedChildCount(); j++ {
			item := n.NamedChild(j)
			name := nativeNodeText(item, source)
			alias := "rsa"
			if item.Kind() == "aliased_import" {
				name = nativeNodeText(item.ChildByFieldName("name"), source)
				alias = nativeNodeText(item.ChildByFieldName("alias"), source)
			}
			if name != "rsa" {
				continue
			}
			importCount++
			if importCount > 64 {
				return out
			}
			if _, exists := modules[alias]; exists {
				blocked[alias] = true
			}
			modules[alias] = n.EndByte()
			stack := []*ts.Node{item}
			for len(stack) > 0 {
				x := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if x.Kind() == "identifier" {
					imports[x.StartByte()] = true
				}
				for k := uint(0); k < x.NamedChildCount(); k++ {
					stack = append(stack, x.NamedChild(k))
				}
			}
			if len(modules) > 64 {
				return out
			}
		}
	}
	// File-wide uncertainty closes propagation; module generation calls can
	// still be normalized below without upgrading unresolved parameters.
	if len(modules) == 0 {
		hasRSA := false
		for _, binding := range direct {
			if binding.target == "rsa.generate_private_key" {
				hasRSA = true
				break
			}
		}
		if !hasRSA {
			return out
		}
	}
	unsafe := false
	refs := map[string][]*ts.Node{}
	var wrappers []pythonWrapper
	for i := uint(0); i < root.NamedChildCount(); i++ {
		n := root.NamedChild(i)
		if n.Kind() != "function_definition" {
			continue
		}
		fields := 0
		for j := uint(0); j < n.NamedChildCount(); j++ {
			if n.NamedChild(j).Kind() != "comment" {
				fields++
			}
		}
		if fields != 3 {
			continue
		}
		async := false
		for j := uint(0); j < n.ChildCount(); j++ {
			if n.Child(j).Kind() == "async" {
				async = true
			}
		}
		if async {
			continue
		}
		params, body := n.ChildByFieldName("parameters"), n.ChildByFieldName("body")
		if params == nil || params.NamedChildCount() != 1 || params.NamedChild(0).Kind() != "identifier" || body == nil {
			continue
		}
		var ret *ts.Node
		bodyOK, docSeen := true, false
		for j := uint(0); j < body.NamedChildCount(); j++ {
			statement := body.NamedChild(j)
			if statement.Kind() == "comment" {
				continue
			}
			if ret == nil && !docSeen && pythonPlainWrapperDocstring(statement, source) {
				docSeen = true
				continue
			}
			if ret != nil {
				bodyOK = false
				break
			}
			ret = statement
		}
		if !bodyOK || ret == nil || ret.Kind() != "return_statement" || ret.NamedChildCount() != 1 || ret.NamedChild(0).Kind() != "call" {
			continue
		}
		name := nativeNodeText(n.ChildByFieldName("name"), source)
		wrappers = append(wrappers, pythonWrapper{name, nativeNodeText(params.NamedChild(0), source), n, ret.NamedChild(0)})
		refs[name] = nil
		if len(wrappers) > 32 {
			return out
		}
	}
	stack := []*ts.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Kind() == "wildcard_import" {
			unsafe = true
		}
		if n.Kind() == "assignment" && lineCounts[int(n.StartPosition().Row)+1] == 0 {
			left := n.ChildByFieldName("left")
			if left != nil && left.Kind() == "attribute" && nativeNodeText(left.ChildByFieldName("attribute"), source) == "generate_private_key" {
				if _, known := modules[nativeNodeText(left.ChildByFieldName("object"), source)]; known {
					out[int(n.StartPosition().Row)+1] = nil
				}
			}
		}
		if n.Kind() == "identifier" {
			name := nativeNodeText(n, source)
			switch name {
			case "exec", "eval", "globals", "locals", "vars", "setattr", "delattr", "__import__", "__dict__", "__globals__":
				unsafe = true
			}
			if _, exists := refs[name]; exists && len(refs[name]) < 3 {
				refs[name] = append(refs[name], n)
			}
			if _, exists := modules[name]; exists && !imports[n.StartByte()] {
				p := n.Parent()
				valid := p != nil && p.Kind() == "attribute" && p.ChildByFieldName("object") != nil && p.ChildByFieldName("object").StartByte() == n.StartByte() && p.Parent() != nil && p.Parent().Kind() == "call" && p.Parent().ChildByFieldName("function").StartByte() == p.StartByte()
				if !valid {
					blocked[name] = true
				}
			}
		}
		for j := uint(0); j < n.NamedChildCount(); j++ {
			stack = append(stack, n.NamedChild(j))
		}
	}
	qualified := func(call *ts.Node) bool {
		f := call.ChildByFieldName("function")
		if f == nil {
			return false
		}
		if f.Kind() == "identifier" {
			b, ok := direct[nativeNodeText(f, source)]
			return ok && b.target == "rsa.generate_private_key" && int(call.StartByte()) >= b.after
		}
		if f.Kind() != "attribute" || nativeNodeText(f.ChildByFieldName("attribute"), source) != "generate_private_key" {
			return false
		}
		obj := f.ChildByFieldName("object")
		if obj == nil || obj.Kind() != "identifier" {
			return false
		}
		name := nativeNodeText(obj, source)
		after, ok := modules[name]
		return ok && !blocked[name] && call.StartByte() >= after
	}
	for _, c := range calls {
		if !qualified(c) {
			continue
		}
		line := int(c.StartPosition().Row) + 1
		args := pythonDirectArguments(c.ChildByFieldName("arguments"), source)
		if unsafe || lineCounts[line] > 1 {
			args = "(UNKNOWN)"
		}
		out[line] = appendUnique(out[line], "rsa.generate_private_key"+args)
	}
	if unsafe {
		return out
	}
	for _, w := range wrappers {
		if !qualified(w.primitive) {
			continue
		}
		args := w.primitive.ChildByFieldName("arguments")
		if args == nil {
			continue
		}
		valid := true
		sizeFound := false
		keywords := map[string]bool{}
		for i := uint(0); i < args.NamedChildCount(); i++ {
			a := args.NamedChild(i)
			if a.Kind() != "keyword_argument" {
				valid = false
				break
			}
			name := nativeNodeText(a.ChildByFieldName("name"), source)
			if keywords[name] {
				valid = false
				break
			}
			keywords[name] = true
			value := a.ChildByFieldName("value")
			if name == "key_size" && !sizeFound && value != nil && value.Kind() == "identifier" && nativeNodeText(value, source) == w.parameter {
				sizeFound = true
			} else if name != "public_exponent" || value == nil || value.Kind() != "integer" {
				valid = false
				break
			}
		}
		if !valid || !sizeFound {
			continue
		}
		// Declaration plus exactly one direct call, with no alias/rebinding use.
		uses := refs[w.name]
		if len(uses) != 2 {
			continue
		}
		var caller *ts.Node
		for _, use := range uses {
			if use.StartByte() == w.definition.ChildByFieldName("name").StartByte() {
				continue
			}
			p := use.Parent()
			if p != nil && p.Kind() == "call" && p.ChildByFieldName("function").StartByte() == use.StartByte() {
				caller = p
			}
		}
		if caller == nil || caller.StartByte() < w.definition.EndByte() || !pythonTopLevelCall(caller, root) {
			continue
		}
		values := caller.ChildByFieldName("arguments")
		if values == nil || values.NamedChildCount() != 1 {
			continue
		}
		value := values.NamedChild(0)
		if value.Kind() == "keyword_argument" {
			if nativeNodeText(value.ChildByFieldName("name"), source) != w.parameter {
				continue
			}
			value = value.ChildByFieldName("value")
		}
		if value == nil || value.Kind() != "integer" {
			continue
		}
		bits, err := strconv.ParseInt(strings.ReplaceAll(nativeNodeText(value, source), "_", ""), 0, 64)
		if err != nil || bits < 100 || bits > 65536 {
			continue
		}
		line := int(w.primitive.StartPosition().Row) + 1
		if lineCounts[line] != 1 || lineCounts[int(caller.StartPosition().Row)+1] != 1 {
			continue
		}
		out[line] = []string{"rsa.generate_private_key(key_size=" + strconv.FormatInt(bits, 10) + ")", pythonWrapperProof, "wrapper-call-line=" + strconv.FormatUint(uint64(caller.StartPosition().Row+1), 10)}
	}
	return out
}

func pythonPlainWrapperDocstring(node *ts.Node, source []byte) bool {
	if node.Kind() != "expression_statement" || node.NamedChildCount() != 1 || node.NamedChild(0).Kind() != "string" {
		return false
	}
	text := nativeNodeText(node.NamedChild(0), source)
	return strings.HasPrefix(text, "\"") || strings.HasPrefix(text, "'") // Not f-strings or other evaluated expressions.
}

func pythonTopLevelCall(call, root *ts.Node) bool {
	p := call.Parent()
	if p == nil {
		return false
	}
	if p.Kind() == "assignment" {
		if p.ChildByFieldName("right") == nil || p.ChildByFieldName("right").StartByte() != call.StartByte() {
			return false
		}
		p = p.Parent()
	}
	return p != nil && p.Kind() == "expression_statement" && p.Parent() != nil && p.Parent().Id() == root.Id()
}
