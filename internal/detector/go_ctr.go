package detector

import (
	"go/ast"
	"go/token"
)

const goCTRSourceRule = "go-ctr-stream-source"

type goCTRLinks struct {
	constructors map[*ast.CallExpr]bool
	uses         map[*ast.CallExpr]bool
}

// Link only an immediate next-statement XORKeyStream call in the same lexical
// block and on the same local variable created by an exact NewCTR call. A
// nested block is inspected independently; branch execution remains unknown.
// Other control flow, assignments, aliases, escapes and receiver types remain
// unresolved.
func goCTRLinkedUses(file *ast.File, imports map[string]string) goCTRLinks {
	links := goCTRLinks{constructors: map[*ast.CallExpr]bool{}, uses: map[*ast.CallExpr]bool{}}
	ast.Inspect(file, func(node ast.Node) bool {
		block, ok := node.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i := 0; i+1 < len(block.List); i++ {
			assign, ok := block.List[i].(*ast.AssignStmt)
			if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
				continue
			}
			name, ok := assign.Lhs[0].(*ast.Ident)
			if !ok || name.Obj == nil || name.Name == "_" {
				continue
			}
			constructor, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok || goOwnedSelector(constructor.Fun, imports, "crypto/cipher") != "NewCTR" || len(constructor.Args) != 2 || constructor.Ellipsis.IsValid() {
				continue
			}
			statement, ok := block.List[i+1].(*ast.ExprStmt)
			if !ok {
				continue
			}
			use, ok := statement.X.(*ast.CallExpr)
			if !ok || len(use.Args) != 2 || use.Ellipsis.IsValid() {
				continue
			}
			selector, ok := use.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "XORKeyStream" {
				continue
			}
			receiver, ok := selector.X.(*ast.Ident)
			if !ok || receiver.Obj != name.Obj {
				continue
			}
			links.constructors[constructor] = true
			links.uses[use] = true
		}
		return true
	})
	return links
}

func goCTRSourceCall(call *ast.CallExpr, imports map[string]string, links goCTRLinks) string {
	if goOwnedSelector(call.Fun, imports, "crypto/cipher") != "NewCTR" || len(call.Args) != 2 || call.Ellipsis.IsValid() {
		return ""
	}
	role := "ctr-stream-construction-source"
	if links.constructors[call] {
		role = "ctr-stream-transform-source"
	}
	return "crypto/cipher.NewCTR(<opaque>); role=" + role + "; block=unknown; iv=unknown; direction=unknown; provenance=bounded-go-ctr-v1"
}

func goCTRSourceSensitiveCall(call *ast.CallExpr, imports map[string]string, links goCTRLinks) bool {
	return links.uses[call] || goOwnedSelector(call.Fun, imports, "crypto/cipher") == "NewCTR"
}
