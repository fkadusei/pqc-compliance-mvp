package detector

import (
	"go/ast"
	"go/token"
)

func goOwnedSelector(expr ast.Expr, imports map[string]string, path string) string {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	root, ok := selector.X.(*ast.Ident)
	if !ok || root.Obj != nil || imports[root.Name] != path {
		return ""
	}
	return selector.Sel.Name
}

func goRSASignatureMethod(call *ast.CallExpr, imports map[string]string) string {
	name := goOwnedSelector(call.Fun, imports, "crypto/rsa")
	switch name {
	case "SignPKCS1v15", "VerifyPKCS1v15", "SignPSS", "VerifyPSS":
		return name
	}
	return ""
}

func goDeclaredHash(expr ast.Expr, imports map[string]string) string {
	if literal, ok := expr.(*ast.BasicLit); ok && literal.Kind == token.INT && literal.Value == "0" {
		return "raw"
	}
	switch goOwnedSelector(expr, imports, "crypto") {
	case "MD5":
		return "MD5"
	case "MD5SHA1":
		return "MD5-SHA1"
	case "SHA1":
		return "SHA-1"
	case "SHA224":
		return "SHA-224"
	case "SHA256":
		return "SHA-256"
	case "SHA384":
		return "SHA-384"
	case "SHA512":
		return "SHA-512"
	case "SHA512_224":
		return "SHA-512/224"
	case "SHA512_256":
		return "SHA-512/256"
	case "SHA3_224":
		return "SHA3-224"
	case "SHA3_256":
		return "SHA3-256"
	case "SHA3_384":
		return "SHA3-384"
	case "SHA3_512":
		return "SHA3-512"
	}
	return "unknown"
}

// SignPSS may replace its hash argument with opts.Hash. Unknown options cannot
// leave a falsely authoritative digest. VerifyPSS explicitly ignores opts.Hash.
func goPSSSigningHash(first string, expr ast.Expr, imports map[string]string) string {
	if id, ok := expr.(*ast.Ident); ok && id.Name == "nil" && id.Obj == nil {
		return first
	}
	address, ok := expr.(*ast.UnaryExpr)
	if !ok || address.Op != token.AND {
		return "unknown"
	}
	literal, ok := address.X.(*ast.CompositeLit)
	if !ok || goOwnedSelector(literal.Type, imports, "crypto/rsa") != "PSSOptions" || len(literal.Elts) > 2 {
		return "unknown"
	}
	seen := map[string]bool{}
	result := first
	for _, elem := range literal.Elts {
		pair, ok := elem.(*ast.KeyValueExpr)
		if !ok {
			return "unknown"
		}
		name, ok := pair.Key.(*ast.Ident)
		if !ok || seen[name.Name] {
			return "unknown"
		}
		seen[name.Name] = true
		switch name.Name {
		case "Hash":
			hash := goDeclaredHash(pair.Value, imports)
			if hash != "raw" {
				result = hash
			}
		case "SaltLength": // Value deliberately not retained or used for entropy proof.
		default:
			return "unknown"
		}
	}
	return result
}

func goRSASignatureFact(call *ast.CallExpr, method string, imports map[string]string) string {
	role, hashAt, arity := "signing", 2, 4
	if method == "VerifyPKCS1v15" || method == "VerifyPSS" {
		role, hashAt = "verification", 1
	}
	if method == "SignPSS" || method == "VerifyPSS" {
		arity = 5
	}
	digest := "unknown"
	if len(call.Args) != arity || call.Ellipsis.IsValid() {
		role = "unresolved"
	} else {
		digest = goDeclaredHash(call.Args[hashAt], imports)
		if method == "SignPSS" {
			digest = goPSSSigningHash(digest, call.Args[4], imports)
		}
	}
	return "rsa." + method + "(<redacted>); role=" + role + "; digest=" + digest + "; provenance=bounded-go-rsa-signature-v1"
}

func goOpaqueCalls(file *ast.File, imports map[string]string, ctrLinks goCTRLinks) map[*ast.CallExpr]bool {
	opaque := map[*ast.CallExpr]bool{}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if call, ok := n.(*ast.CallExpr); ok && (goRSASignatureMethod(call, imports) != "" || goSourceSensitiveCall(call, imports) || goCTRSourceSensitiveCall(call, imports, ctrLinks) || goResticSourceSensitiveCall(call, imports)) {
			for _, parent := range stack {
				if enclosing, ok := parent.(*ast.CallExpr); ok {
					opaque[enclosing] = true
				}
			}
		}
		stack = append(stack, n)
		return true
	})
	// A wrapper containing an opaque call may contain sibling calls. Mask
	// those too, while still visiting the admitted inner call itself.
	var masked []bool
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			masked = masked[:len(masked)-1]
			return true
		}
		inside := len(masked) > 0 && masked[len(masked)-1]
		if call, ok := n.(*ast.CallExpr); ok && (inside || opaque[call]) {
			opaque[call] = true
			inside = true
		}
		masked = append(masked, inside)
		return true
	})
	return opaque
}
