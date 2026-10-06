package detector

import "go/ast"

const (
	goRandomReadRule          = "go-crypto-rng-read"
	goConstantTimeCompareRule = "go-constant-time-compare"
)

// goSourceCall admits only exact, unshadowed standard-library source calls.
// Arguments are never printed or retained: they can contain key material.
func goSourceCall(call *ast.CallExpr, imports map[string]string) (string, string) {
	if call.Ellipsis.IsValid() {
		return "", ""
	}
	if goOwnedSelector(call.Fun, imports, "crypto/subtle") == "ConstantTimeCompare" && len(call.Args) == 2 {
		return goConstantTimeCompareRule, "crypto/subtle.ConstantTimeCompare(<opaque>); role=constant-time-comparison-source; provenance=bounded-go-subtle-v1"
	}
	if goOwnedSelector(call.Fun, imports, "crypto/rand") == "Read" && len(call.Args) == 1 {
		return goRandomReadRule, "crypto/rand.Read(<opaque>); role=random-read-source; provenance=bounded-go-rng-v1"
	}
	if goOwnedSelector(call.Fun, imports, "io") == "ReadFull" && len(call.Args) == 2 && goOwnedSelector(call.Args[0], imports, "crypto/rand") == "Reader" {
		return goRandomReadRule, "io.ReadFull(crypto/rand.Reader,<opaque>); role=random-read-source; provenance=bounded-go-rng-v1"
	}
	if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Read" && len(call.Args) == 1 &&
		goOwnedSelector(selector.X, imports, "crypto/rand") == "Reader" {
		return goRandomReadRule, "crypto/rand.Reader.Read(<opaque>); role=random-read-source; provenance=bounded-go-rng-v1"
	}
	return "", ""
}

// Mask invalid-arity variants too. They do not become findings, but their
// arguments must not leak through another rule on the same source line.
func goSourceSensitiveCall(call *ast.CallExpr, imports map[string]string) bool {
	if goOwnedSelector(call.Fun, imports, "crypto/subtle") == "ConstantTimeCompare" ||
		goOwnedSelector(call.Fun, imports, "crypto/rand") == "Read" {
		return true
	}
	if goOwnedSelector(call.Fun, imports, "io") == "ReadFull" && len(call.Args) > 0 &&
		goOwnedSelector(call.Args[0], imports, "crypto/rand") == "Reader" {
		return true
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	return ok && selector.Sel.Name == "Read" && goOwnedSelector(selector.X, imports, "crypto/rand") == "Reader"
}
