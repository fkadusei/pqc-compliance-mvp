package detector

import "strings"

type csharpInventoryAnalyzer struct{ base *csharpHMACAnalyzer }

func (a *csharpInventoryAnalyzer) BudgetExceeded() bool { return a.base.receiverBudgetExceeded }

func withCSharpInventory(base Analyzer) Analyzer {
	if a, ok := base.(*csharpHMACAnalyzer); ok {
		return &csharpInventoryAnalyzer{base: a}
	}
	return base
}
func csharpInventoryCallee(fact string) (string, string) {
	open := strings.IndexByte(fact, '(')
	if open < 0 {
		return "", ""
	}
	name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(fact[:open]), "new "))
	name = strings.TrimPrefix(strings.TrimPrefix(name, "global::"), "System.Security.Cryptography.")
	name = strings.TrimPrefix(name, "Microsoft.AspNetCore.Cryptography.KeyDerivation.")
	parts := strings.Split(name, ".")
	if len(parts) != 2 {
		return "", ""
	}
	return parts[0], parts[1]
}
func csharpHashDigest(typ string) string {
	switch typ {
	case "MD5":
		return "MD5"
	case "SHA1":
		return "SHA-1"
	case "SHA256":
		return "SHA-256"
	case "SHA384":
		return "SHA-384"
	case "SHA512":
		return "SHA-512"
	case "SHA3_256":
		return "SHA3-256"
	case "SHA3_384":
		return "SHA3-384"
	case "SHA3_512":
		return "SHA3-512"
	}
	return ""
}
func (a *csharpInventoryAnalyzer) projected(line int, raw string) (ordinary, hash, rng []string) {
	for _, fact := range a.base.Analyze(line, raw).Facts {
		if csharpStaticMethodFact(fact) {
			continue
		}
		if _, rule := csharpBaseConstruction(fact); rule != "" {
			continue
		}
		typ, method := csharpInventoryCallee(fact)
		if method == "Pbkdf2" && (typ == "Rfc2898DeriveBytes" || typ == "KeyDerivation") {
			continue // Dedicated admission replaces raw arguments, including rejected ownership.
		}
		if method == "Create" && (csharpHashDigest(typ) != "" || typ == "HashAlgorithm") {
			continue
		}
		if csharpRNGType(typ) {
			if method == "Create" || method == "Fill" {
				continue
			}
			if method == "GetBytes" || method == "GetNonZeroBytes" {
				if len(a.base.rngOperations[line]) == 0 && len(a.base.staticInventory[line]["csharp-crypto-rng"]) == 0 {
					rng = appendUnique(rng, "RandomNumberGenerator.GetBytes(<redacted>); receiver-unresolved; provenance=bounded-csharp-rng-v1")
				}
				continue
			}
		}
		for _, span := range reverseCallSpans(fact) {
			if csharpStaticMethodFact(fact[span[0]:]) {
				if end, ok := balancedCallEnd([]byte(fact), span[1]-1); ok {
					fact = fact[:span[0]] + "<opaque-static-call>" + fact[end:]
				}
				continue
			}
			if _, rule := csharpBaseConstruction(fact[span[0]:]); rule != "" {
				if end, ok := balancedCallEnd([]byte(fact), span[1]-1); ok {
					fact = fact[:span[0]] + "<opaque-construction>" + fact[end:]
				}
				continue
			}
			typ, method := csharpInventoryCallee(fact[span[0]:])
			if csharpRNGType(typ) || method == "Pbkdf2" && (typ == "Rfc2898DeriveBytes" || typ == "KeyDerivation") || method == "Create" && (csharpHashDigest(typ) != "" || typ == "HashAlgorithm") {
				if end, ok := balancedCallEnd([]byte(fact), span[1]-1); ok {
					fact = fact[:span[0]] + "<opaque-crypto-call>" + fact[end:]
				}
			}
		}
		ordinary = appendUnique(ordinary, fact)
	}
	hash = appendUnique(hash, a.base.staticInventory[line]["csharp-hash-factory"]...)
	rng = appendUnique(rng, a.base.staticInventory[line]["csharp-crypto-rng"]...)
	rng = appendUnique(rng, a.base.rngOperations[line]...)
	return
}
func (a *csharpInventoryAnalyzer) Analyze(line int, raw string) Line {
	l := a.base.Analyze(line, raw)
	l.Detector = strings.TrimSuffix(l.Detector, "-v3") + "-v9"
	ordinary, hash, rng := a.projected(line, raw)
	l.Facts = append(append(ordinary, hash...), rng...)
	l.Facts = append(l.Facts, a.base.staticInventory[line]["csharp-pbkdf2"]...)
	for _, rule := range []string{"csharp-static-mac", "csharp-static-hash"} {
		l.Facts = append(l.Facts, a.base.staticInventory[line][rule]...)
	}
	for _, rule := range []string{"rsa", "aes-block", "aes-gcm", "pbkdf2"} {
		l.Facts = append(l.Facts, a.ConstructionFacts(line, rule)...)
	}
	l.Searchable = strings.Join(l.Facts, " ")
	if len(l.Facts) > 0 {
		l.Kind = "code"
	}
	if len(a.base.rngOperations[line]) > 0 {
		l.Confidence = "MEDIUM"
	}
	return l
}

func (a *csharpInventoryAnalyzer) ConstructionFacts(line int, rule string) []string {
	facts := append([]string(nil), a.base.construction[line][rule]...)
	if len(facts) > 0 {
		return facts
	}
	if filter, ok := a.base.base.(RuleFilter); ok && !filter.AllowsRule(line, rule) {
		return nil
	}
	for _, fact := range a.base.Analyze(line, "").Facts {
		name, id := csharpBaseConstruction(fact)
		if id == rule && id != "" {
			facts = appendUnique(facts, csharpConstructionFact(name, "unknown", "unknown", "unresolved"))
		}
	}
	return facts
}
func (a *csharpInventoryAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	if rule == "csharp-static-mac" || rule == "csharp-static-hash" {
		return append([]string(nil), a.base.staticInventory[line][rule]...), true
	}
	if rule == "csharp-pbkdf2" {
		return append([]string(nil), a.base.staticInventory[line][rule]...), true
	}
	ordinary, hash, rng := a.projected(line, "")
	if rule == "csharp-hash-factory" {
		return append([]string(nil), hash...), true
	}
	if rule == "csharp-crypto-rng" {
		return append([]string(nil), rng...), true
	}
	if rule == "hmac" || rule == "csharp-unresolved-hmac-call" {
		return a.base.RuleFacts(line, rule)
	}
	return append([]string(nil), ordinary...), true
}
func (a *csharpInventoryAnalyzer) AllowsRule(line int, rule string) bool {
	facts, _ := a.RuleFacts(line, rule)
	return len(facts) > 0
}
