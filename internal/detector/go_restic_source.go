package detector

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

const (
	goScryptSourceRule   = "go-scrypt-source"
	goPoly1305SourceRule = "go-poly1305-source"
	goSHA256SourceRule   = "go-sha256-source"
	goOpenPGPSourceRule  = "go-openpgp-source"
)

func isGoResticSourceRule(rule string) bool {
	return rule == goScryptSourceRule || rule == goPoly1305SourceRule || rule == goSHA256SourceRule || rule == goOpenPGPSourceRule
}

// Six exact direct source forms, not type-checking or target execution. No
// data argument is printed, followed or retained; only bounded direct integer
// request literals are retained, never actual costs/strength. Sensitive malformed
// variants are masked too.
func goResticSourceShape(call *ast.CallExpr, imports map[string]string) (rule, fact string, arity int) {
	switch {
	case goOwnedSelector(call.Fun, imports, "golang.org/x/crypto/scrypt") == "Key":
		return goScryptSourceRule, "golang.org/x/crypto/scrypt.Key(<opaque>); role=kdf-request-source; requested-cost=unknown; requested-output=unknown; provenance=bounded-go-scrypt-v1", 6
	case goOwnedSelector(call.Fun, imports, "golang.org/x/crypto/poly1305") == "Sum":
		return goPoly1305SourceRule, "golang.org/x/crypto/poly1305.Sum(<opaque>); role=mac-computation-source; provenance=bounded-go-poly1305-v1", 3
	case goOwnedSelector(call.Fun, imports, "golang.org/x/crypto/poly1305") == "Verify":
		return goPoly1305SourceRule, "golang.org/x/crypto/poly1305.Verify(<opaque>); role=mac-verification-source; provenance=bounded-go-poly1305-v1", 3
	case goOwnedSelector(call.Fun, imports, "crypto/sha256") == "New":
		return goSHA256SourceRule, "crypto/sha256.New(<opaque>); role=hash-construction-source; provenance=bounded-go-sha256-v1", 0
	case goOwnedSelector(call.Fun, imports, "crypto/sha256") == "Sum256":
		return goSHA256SourceRule, "crypto/sha256.Sum256(<opaque>); role=hash-computation-source; provenance=bounded-go-sha256-v1", 1
	case goOwnedSelector(call.Fun, imports, "golang.org/x/crypto/openpgp") == "CheckArmoredDetachedSignature":
		return goOpenPGPSourceRule, "golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature(<opaque>); role=detached-verification-source; signature-algorithm=unknown; provenance=bounded-go-openpgp-v1", 3
	}
	return "", "", 0
}

func goResticSourceCall(call *ast.CallExpr, imports map[string]string) (string, string) {
	rule, fact, arity := goResticSourceShape(call, imports)
	if rule == "" || call.Ellipsis.IsValid() || len(call.Args) != arity {
		return "", ""
	}
	if rule == goScryptSourceRule {
		values := []string{goScryptLiteral(call.Args[2]), goScryptLiteral(call.Args[3]), goScryptLiteral(call.Args[4])}
		cost := "unknown"
		if strings.Join(values, ",") != "unknown,unknown,unknown" {
			cost = strings.Join(values, ",")
		}
		fact = strings.Replace(fact, "requested-cost=unknown; requested-output=unknown", "requested-cost="+cost+"; requested-output="+goScryptLiteral(call.Args[5]), 1)
	}
	return rule, fact
}

// Requested non-secret numeric literals only. No constants, dataflow, buffer
// inspection or interpretation as actual KDF/key/entropy strength.
func goScryptLiteral(expr ast.Expr) string {
	v, ok := expr.(*ast.BasicLit)
	if !ok || v.Kind != token.INT {
		return "unknown"
	}
	n, err := strconv.ParseUint(strings.ReplaceAll(v.Value, "_", ""), 0, 64)
	if err != nil || n > 1_000_000_000 {
		return "unknown"
	}
	return strconv.FormatUint(n, 10)
}

func goResticSourceSensitiveCall(call *ast.CallExpr, imports map[string]string) bool {
	rule, _, _ := goResticSourceShape(call, imports)
	return rule != ""
}
