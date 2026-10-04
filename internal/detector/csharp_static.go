package detector

import "strings"

func csharpStaticRule(typ string) string {
	if csharpHMACType(typ) && typ != "HMAC" {
		return "csharp-static-mac"
	}
	if csharpHashDigest(typ) != "" {
		return "csharp-static-hash"
	}
	return ""
}

func csharpStaticProfile(tokens []javaConfigToken, open, close int, typ, method string) string {
	args := csharpCallArguments(tokens, open, close)
	mac := csharpHMACType(typ)
	valid := false
	if method == "HashData" {
		valid = !mac && (len(args) == 1 || len(args) == 2) || mac && (len(args) == 2 || len(args) == 3)
	} else if method == "TryHashData" {
		valid = !mac && len(args) == 3 || mac && len(args) == 4
		if valid {
			valid = len(args[len(args)-1]) > 1 && args[len(args)-1][0].text == "out"
		}
	}
	for _, arg := range args {
		if len(arg) == 0 || arg[0].kind == 'n' || arg[0].text == "null" || arg[0].text == "true" || arg[0].text == "false" || len(arg) > 1 && arg[1].text == ":" {
			valid = false
		}
	}
	role := "unresolved-call"
	if valid {
		role = "source-call"
	}
	return typ + "." + method + "(<redacted>); static-role=" + role + "; ownership=owned; provenance=bounded-csharp-static-v1"
}

func csharpStaticCallee(fact string) (string, string, string) {
	typ, method := csharpInventoryCallee(fact)
	if method != "HashData" && method != "TryHashData" {
		return "", "", ""
	}
	return typ, method, csharpStaticRule(typ)
}

func csharpUnresolvedStaticProfile(typ, method string) string {
	return typ + "." + method + "(<redacted>); static-role=unresolved-call; ownership=unresolved; provenance=bounded-csharp-static-v1"
}

func csharpStaticMethodFact(fact string) bool {
	_, _, rule := csharpStaticCallee(fact)
	return rule != "" && strings.Contains(fact, "(")
}
