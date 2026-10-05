package detector

import (
	"bytes"
	"regexp"
	"strings"
)

// C# HMAC construction and source operations are different observations.
// Receiver tracing is local/declared-type only, never key/digest/runtime proof.
type csharpHMACAnalyzer struct {
	base                   Analyzer
	operations             map[int][]string
	rngOperations          map[int][]string
	staticInventory        map[int]map[string][]string
	construction           map[int]map[string][]string
	factories              map[int][]string
	receiverCandidates     map[int][]string
	receiverBudgetExceeded bool
}

func csharpReceiverType(name string) bool {
	return csharpHMACType(name) || name == "RandomNumberGenerator" || name == "RNGCryptoServiceProvider"
}
func csharpRNGType(name string) bool {
	return name == "RandomNumberGenerator" || name == "RNGCryptoServiceProvider"
}
func csharpInventoryType(name string) bool {
	return csharpReceiverType(name) || csharpHashDigest(name) != "" || name == "RSA" || name == "Aes" || name == "AesGcm" || name == "HashAlgorithm" || name == "HashAlgorithmName" || name == "Rfc2898DeriveBytes" || name == "KeyDerivation" || name == "KeyDerivationPrf"
}

func csharpInventoryNamespace(name string) string {
	if name == "KeyDerivation" || name == "KeyDerivationPrf" {
		return "Microsoft.AspNetCore.Cryptography.KeyDerivation."
	}
	return "System.Security.Cryptography."
}

func csharpHMACType(name string) bool {
	switch name {
	case "HMAC", "HMACMD5", "HMACSHA1", "HMACSHA256", "HMACSHA384", "HMACSHA512", "HMACSHA3_256", "HMACSHA3_384", "HMACSHA3_512":
		return true
	}
	return false
}

func csharpHMACCallee(fact string) (string, string) {
	open := strings.IndexByte(fact, '(')
	if open < 0 {
		return "", ""
	}
	name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(fact[:open]), "new "))
	name = strings.TrimPrefix(name, "global::")
	name = strings.TrimPrefix(name, "System.Security.Cryptography.")
	parts := strings.Split(name, ".")
	if !csharpHMACType(parts[0]) {
		return "", ""
	}
	if len(parts) == 1 {
		return parts[0], "constructor"
	}
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "", ""
}

func withCSharpHMAC(base Analyzer, source []byte) Analyzer {
	a := &csharpHMACAnalyzer{base: base, operations: map[int][]string{}, rngOperations: map[int][]string{}, staticInventory: map[int]map[string][]string{}, construction: map[int]map[string][]string{}, factories: map[int][]string{}, receiverCandidates: map[int][]string{}}
	if len(source) > 2*1024*1024 {
		a.receiverBudgetExceeded = true
		return a
	}
	safe, valid := sanitizeCStyle(source)
	if !valid {
		a.receiverBudgetExceeded = true
		return a
	}
	masked := maskCStyleStrings(safe)
	if bytes.HasPrefix(masked, []byte{0xef, 0xbb, 0xbf}) {
		copy(masked[:3], "   ")
	}
	// Reuse bounded data-only tokenization, not Java name/type/expression inference.
	c, valid := newJavaConfiguration(masked)
	if !valid {
		a.receiverBudgetExceeded = true
		return a
	}
	tokens := c.tokens
	usings := newCSharpUsingContext(c)
	aliases := usings.aliases
	conflicts := localCryptoTypes(".cs", masked)
	for _, match := range localTypeDeclaration.FindAllSubmatch(masked, -1) {
		if csharpInventoryType(string(match[1])) {
			conflicts[string(match[1])] = true
		}
	}
	ownCryptoNamespace := regexp.MustCompile(`\bnamespace\s+System\s*\.\s*Security\s*\.\s*Cryptography\s*(?:\{|;)`).Match(masked)
	ownKeyDerivationNamespace := regexp.MustCompile(`\bnamespace\s+Microsoft\s*\.\s*AspNetCore\s*\.\s*Cryptography\s*\.\s*KeyDerivation\s*(?:\{|;)`).Match(masked)
	for _, match := range regexp.MustCompile(`\b(?:var|object|dynamic|[A-Za-z_][A-Za-z0-9_]*)\s*\??\s+(RSA|Aes|AesGcm|Rfc2898DeriveBytes|KeyDerivation|HashAlgorithmName|KeyDerivationPrf|Microsoft|System)\s*[=,;){]`).FindAllSubmatch(masked, -1) {
		conflicts[string(match[1])] = true
	}
	for name, conflict := range usings.conflicts {
		conflicts[name] = conflicts[name] || conflict
	}
	for name, typ := range aliases {
		if (ownCryptoNamespace || ownKeyDerivationNamespace) && conflicts[typ] {
			conflicts[name] = true
		}
	}
	for _, match := range localTypeDeclaration.FindAllSubmatch(masked, -1) {
		if string(match[1]) == "System" || string(match[1]) == "Microsoft" {
			conflicts[string(match[1])] = true
		}
	}
	for _, match := range regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\??\s+([A-Za-z_][A-Za-z0-9_]*)\s*[=,;){]`).FindAllSubmatch(masked, -1) {
		if string(match[1]) != "using" && (aliases[string(match[2])] != "" || csharpInventoryType(string(match[2]))) {
			conflicts[string(match[2])] = true
		}
	}
	ownedType := func(end int) bool {
		if end < 0 || !csharpInventoryType(tokens[end].text) && aliases[tokens[end].text] == "" {
			return false
		}
		if end > 0 && tokens[end-1].text == "." {
			namespace := strings.Split(strings.TrimSuffix(csharpInventoryNamespace(tokens[end].text), "."), ".")
			if end < 2*len(namespace) || conflicts[namespace[0]] || (ownCryptoNamespace || ownKeyDerivationNamespace) && conflicts[tokens[end].text] {
				return false
			}
			var want []string
			for _, part := range namespace {
				want = append(want, part, ".")
			}
			for j, s := range want {
				if tokens[end-len(want)+j].text != s {
					return false
				}
			}
			return end == len(want) || tokens[end-len(want)-1].text != "."
		}
		return !conflicts[tokens[end].text] && usings.owns(end, tokens[end].text)
	}
	for j := 0; j+1 < len(tokens); j++ {
		if tokens[j+1].text != "(" || !ownedType(j) {
			continue
		}
		typ := tokens[j].text
		if aliases[typ] != "" {
			typ = aliases[typ]
		}
		if typ != "AesGcm" && typ != "Rfc2898DeriveBytes" && !csharpHMACType(typ) {
			continue
		}
		start := j
		for start > 1 && tokens[start-1].text == "." {
			start -= 2
		}
		if start > 1 && tokens[start-1].text == "::" && tokens[start-2].text == "global" {
			start -= 2
		}
		if start == 0 || tokens[start-1].text != "new" {
			continue
		}
		open, close := j+1, tokens[j+1].pair
		if close < open || tokens[close].end-tokens[j].start > 16*1024 {
			continue
		}
		line := 1 + bytes.Count(source[:tokens[start-1].start], []byte("\n"))
		if csharpHMACType(typ) {
			fact := typ + "(); factory-observation"
			if typ == "HMACMD5" {
				fact += "; parameter-provenance=bounded-csharp-hmac-v1"
			}
			a.factories[line] = appendUnique(a.factories[line], fact)
			continue
		}
		if a.construction[line] == nil {
			a.construction[line] = map[string][]string{}
		}
		name := "new " + typ
		rule := csharpConstructionRule(name)
		a.construction[line][rule] = append(a.construction[line][rule], csharpConstructionProfile(tokens, open, close, name, aliases, ownedType))
	}
	for j := 0; j+3 < len(tokens); j++ {
		if tokens[j+1].text != "." || tokens[j+3].text != "(" || !ownedType(j) {
			continue
		}
		close := tokens[j+3].pair
		if close < j+4 || tokens[close].end-tokens[j].start > 16*1024 {
			continue
		}
		typ := tokens[j].text
		if aliases[typ] != "" {
			typ = aliases[typ]
		}
		method := tokens[j+2].text
		if (typ == "RSA" || typ == "Aes") && method == "Create" {
			line := 1 + bytes.Count(source[:tokens[j].start], []byte("\n"))
			if a.construction[line] == nil {
				a.construction[line] = map[string][]string{}
			}
			name := typ + ".Create"
			rule := csharpConstructionRule(name)
			a.construction[line][rule] = append(a.construction[line][rule], csharpConstructionProfile(tokens, j+3, close, name, aliases, ownedType))
		}
		arity := 0
		if close > j+4 {
			arity = 1
			for k := j + 4; k < close; k++ {
				if tokens[k].text == "," {
					arity++
				}
				if tokens[k].pair > k {
					k = tokens[k].pair
				}
			}
		}
		if method == "Create" && arity > 1 || (method == "Fill" || method == "GetBytes") && arity != 1 {
			continue
		}
		rule, fact := "", ""
		if (method == "HashData" || method == "TryHashData") && csharpStaticRule(typ) != "" {
			rule = csharpStaticRule(typ)
			fact = csharpStaticProfile(tokens, j+3, close, typ, method)
		}
		if method == "Pbkdf2" && (typ == "Rfc2898DeriveBytes" || typ == "KeyDerivation") {
			rule = "csharp-pbkdf2"
			fact = csharpPBKDF2Fact(tokens, j+3, close, typ, aliases, ownedType)
		}
		if method == "Create" && (csharpHashDigest(typ) != "" || typ == "HashAlgorithm") {
			rule = "csharp-hash-factory"
			fact = typ + ".Create(<redacted>); hash-factory"
			if digest := csharpHashDigest(typ); digest != "" {
				fact += "; declared-digest=" + digest
			}
			fact += "; provenance=bounded-csharp-hash-v1"
		}
		if csharpRNGType(typ) && (method == "Create" || method == "Fill" || method == "GetBytes") {
			rule = "csharp-crypto-rng"
			role := "source-operation"
			if method == "Create" {
				role = "factory-observation"
			}
			fact = "RandomNumberGenerator." + method + "(<redacted>); " + role + "; provenance=bounded-csharp-rng-v1"
		}
		if fact == "" {
			continue
		}
		line := 1 + bytes.Count(source[:tokens[j].start], []byte("\n"))
		if a.staticInventory[line] == nil {
			a.staticInventory[line] = map[string][]string{}
		}
		if rule == "csharp-pbkdf2" || rule == "csharp-static-mac" || rule == "csharp-static-hash" {
			a.staticInventory[line][rule] = append(a.staticInventory[line][rule], fact)
		} else {
			a.staticInventory[line][rule] = appendUnique(a.staticInventory[line][rule], fact)
		}
	}
	for i, lineText := range strings.Split(string(source), "\n") {
		for _, fact := range base.Analyze(i+1, lineText).Facts {
			typ, method, rule := csharpStaticCallee(fact)
			if rule == "" || len(a.staticInventory[i+1][rule]) > 0 || conflicts[typ] {
				continue
			}
			if a.staticInventory[i+1] == nil {
				a.staticInventory[i+1] = map[string][]string{}
			}
			a.staticInventory[i+1][rule] = appendUnique(a.staticInventory[i+1][rule], csharpUnresolvedStaticProfile(typ, method))
		}
	}
	// Method scopes are identified independently: using/lock/control blocks are
	// not methods. Local functions/lambdas, escapes and duplicate bindings close
	// receiver inference instead of allowing another scope's type to leak in.
	controls := map[string]bool{"if": true, "for": true, "foreach": true, "while": true, "switch": true, "catch": true, "using": true, "lock": true, "fixed": true}
	methodBodies := map[int]bool{}
	for i, tok := range tokens {
		if tok.text == "{" && i > 0 && tokens[i-1].text == ")" {
			open := tokens[i-1].pair
			if open > 0 && tokens[open-1].kind == 'i' && !controls[tokens[open-1].text] {
				methodBodies[i] = true
			}
		}
	}
	fieldsByClass := csharpReceiverFields(c, aliases, ownedType)
	a.receiverBudgetExceeded = fieldsByClass == nil
	fieldCandidates := map[int]string{}
	for method, tok := range tokens {
		if tok.text != "{" || method < 1 || tokens[method-1].text != ")" {
			continue
		}
		open := tokens[method-1].pair
		if open < 1 || tokens[open-1].kind != 'i' || controls[tokens[open-1].text] || tok.pair < method {
			continue
		}
		end := tok.pair
		bindings := map[string]int{}
		types := map[string]int{}
		families := map[string]string{}
		fields := fieldsByClass[c.nearest(tok.scope, "class")]
		for j := method + 1; j+3 < end; j++ {
			if field, ok := fields[tokens[j].text]; ok {
				member, _, _, call := csharpReceiverMember(tokens, j)
				if call && c.nearest(tokens[j].scope, "class") == c.nearest(tok.scope, "class") && (j == 0 || tokens[j-1].text != "." || j >= 2 && tokens[j-2].text == "this") && (csharpHMACType(field.family) && tokens[member].text == "ComputeHash" || csharpRNGType(field.family) && (tokens[member].text == "GetBytes" || tokens[member].text == "GetNonZeroBytes")) {
					fieldCandidates[j] = field.family
				}
			}
		}
		for name, field := range fields {
			if field.eligible && c.nearest(tok.scope, "method") < 0 {
				bindings[name] = 1
				types[name] = field.declaration
				families[name] = field.family
			}
		}
		bindType := func(name string, decl, typeEnd int) {
			if typeEnd >= 0 && tokens[typeEnd].text == "?" {
				typeEnd--
			}
			if !ownedType(typeEnd) {
				return
			}
			typ := tokens[typeEnd].text
			if aliases[typ] != "" {
				typ = aliases[typ]
			}
			types[name] = decl
			families[name] = typ
		}
		bad := false
		for j := open + 1; j < end; j++ {
			t := tokens[j]
			if t.text == "=>" || t.text == "=" && j+1 < end && tokens[j+1].text == ">" || t.text == "delegate" || t.text == "yield" {
				bad = true
			}
			if t.kind != 'i' || j < 1 || j+1 >= len(tokens) || tokens[j-1].text == "." {
				continue
			}
			next, prev := tokens[j+1].text, tokens[j-1]
			declaration := prev.kind == 'i' && !javaControlWord(prev.text) || prev.text == "]" || prev.text == ">" || prev.text == "?" && j >= 2 && ownedType(j-2)
			if declaration && (next == "=" || next == "," || next == ")" || next == ";" || next == "in") {
				bindings[t.text]++
				bindType(t.text, j, j-1)
				if prev.text == "var" && next == "=" && j+3 < end && tokens[j+2].text == "new" {
					for k := j + 3; k < end && k < j+16; k++ {
						if tokens[k].text == "(" {
							bindType(t.text, j, k-1)
							break
						}
						if tokens[k].kind != 'i' && tokens[k].text != "." && tokens[k].text != "::" {
							break
						}
					}
				}
				if prev.text == "var" && next == "=" && j+5 < end {
					for k := j + 2; k < end && k < j+18; k++ {
						if tokens[k].text == "(" {
							if k >= 3 && tokens[k-1].text == "Create" && tokens[k-2].text == "." && ownedType(k-3) {
								typ := tokens[k-3].text
								if aliases[typ] != "" {
									typ = aliases[typ]
								}
								if csharpRNGType(typ) {
									bindType(t.text, j, k-3)
								}
							}
							break
						}
						if tokens[k].kind != 'i' && tokens[k].text != "." && tokens[k].text != "::" {
							break
						}
					}
				}
			} else if csharpReceiverWrite(tokens, j) || prev.text == "ref" || prev.text == "out" || prev.text == "in" {
				bindings[t.text]++
			}
		}
		for j := method + 1; j+3 < end; j++ {
			member, _, _, call := csharpReceiverMember(tokens, j)
			if !call || j > 0 && tokens[j-1].text == "." {
				continue
			}
			family := families[tokens[j].text]
			if csharpHMACType(family) && tokens[member].text == "ComputeHash" || csharpRNGType(family) && (tokens[member].text == "GetBytes" || tokens[member].text == "GetNonZeroBytes") {
				fieldCandidates[j] = family
			}
		}
		if bad || len(bindings) > 128 {
			if len(bindings) > 128 {
				a.receiverBudgetExceeded = true
			}
			continue
		}
		for j := method + 1; j+3 < end; j++ {
			name := tokens[j].text
			member, callOpen, access, call := csharpReceiverMember(tokens, j)
			if !call {
				continue
			}
			field, isField := fields[name]
			qualified := j > 0 && tokens[j-1].text == "."
			if qualified && (!isField || j < 2 || tokens[j-2].text != "this") {
				continue
			}
			decl, exists := types[name]
			if qualified && (!field.eligible || decl != field.declaration) {
				exists = false
			}
			isField = isField && (!exists || decl == field.declaration)
			methodName := tokens[member].text
			rng := csharpRNGType(families[name])
			operationSupported := csharpHMACType(families[name]) && methodName == "ComputeHash" || rng && (methodName == "GetBytes" || methodName == "GetNonZeroBytes")
			if !exists || !isField && decl >= j || bindings[name] != 1 || tokens[j].kind != 'i' || !operationSupported {
				continue
			}
			if isField && c.nearest(tokens[j].scope, "class") != c.nearest(tok.scope, "class") {
				continue
			}
			// A block-local declaration cannot supply a sibling's receiver.
			visible := decl < method
			for scope := tokens[j].scope; scope >= 0; scope = c.scopes[scope].parent {
				if scope == tokens[decl].scope {
					visible = true
					break
				}
			}
			for p := decl - 1; p > method; p-- {
				if tokens[p].text == "(" && tokens[p].pair > decl && p > 0 && tokens[p-1].text == "using" {
					body := tokens[p].pair + 1
					visible = body < end && tokens[body].text == "{" && j > body && j < tokens[body].pair
					break
				}
			}
			if !visible {
				continue
			}
			nested := false
			for s := tokens[j].scope; s >= 0 && s != method; s = c.scopes[s].parent {
				nested = nested || methodBodies[s]
			}
			if nested {
				continue
			}
			close := tokens[callOpen].pair
			if close <= callOpen+1 || close >= end || tokens[close].end-tokens[j].start > 16*1024 {
				continue
			}
			arity := 1
			for k := callOpen + 1; k < close; k++ {
				if tokens[k].text == "," {
					arity++
				}
				if tokens[k].pair > k {
					k = tokens[k].pair
				}
			}
			if arity != 1 && arity != 3 {
				continue
			}
			if close == callOpen+2 && (tokens[callOpen+1].kind == 'n' || tokens[callOpen+1].text == "true" || tokens[callOpen+1].text == "false" || tokens[callOpen+1].text == "null") {
				continue
			}
			// Any non-property use other than this operation/declaration/disposal
			// may escape the receiver. Key property writes never reveal key bytes.
			escaped := false
			for k := decl + 1; !isField && k < end; k++ {
				if tokens[k].text != name || k > 0 && tokens[k-1].text == "." {
					continue
				}
				if k+1 < end && (tokens[k+1].text == "." || (tokens[k+1].text == "?" || tokens[k+1].text == "!") && k+2 < end && tokens[k+2].text == ".") {
					continue
				}
				escaped = true
			}
			if escaped {
				continue
			}
			delete(fieldCandidates, j)
			line := 1 + bytes.Count(source[:tokens[j].start], []byte("\n"))
			suffix := ""
			if isField {
				suffix = "; receiver-basis=field"
			}
			if access == "conditional" {
				suffix += "; receiver-access=conditional"
			}
			if rng {
				a.rngOperations[line] = appendUnique(a.rngOperations[line], "RandomNumberGenerator."+methodName+"(<redacted>); source-operation; provenance=bounded-csharp-rng-v1"+suffix)
			} else {
				a.operations[line] = appendUnique(a.operations[line], "HMAC.ComputeHash(<redacted>); parameter-provenance=bounded-csharp-hmac-receiver-v1"+suffix)
			}
		}
	}
	for j := range tokens {
		family, ok := fieldCandidates[j]
		if !ok {
			continue
		}
		line := 1 + bytes.Count(source[:tokens[j].start], []byte("\n"))
		if csharpRNGType(family) {
			if a.staticInventory[line] == nil {
				a.staticInventory[line] = map[string][]string{}
			}
			a.staticInventory[line]["csharp-crypto-rng"] = appendUnique(a.staticInventory[line]["csharp-crypto-rng"], "RandomNumberGenerator.GetBytes(<redacted>); receiver-unresolved; provenance=bounded-csharp-rng-v1")
		} else {
			a.receiverCandidates[line] = appendUnique(a.receiverCandidates[line], "HMAC.ComputeHash(<redacted>); receiver-unresolved=csharp-hmac-v1")
		}
	}
	return a
}

func (a *csharpHMACAnalyzer) projected(line int, raw string) ([]string, []string, []string) {
	var ordinary, hmac, candidates []string
	for _, fact := range a.base.Analyze(line, raw).Facts {
		if csharpStaticMethodFact(fact) {
			continue
		} // Static calls require dedicated ownership/arity admission.
		typ, call := csharpHMACCallee(fact)
		if typ != "" {
			if call == "constructor" || call == "Create" {
				fact := typ + "(); factory-observation"
				if typ == "HMACMD5" {
					fact += "; parameter-provenance=bounded-csharp-hmac-v1"
				}
				hmac = appendUnique(hmac, fact)
			}
			if call == "HashData" || call == "TryHashData" {
				fact := typ + "." + call + "(<redacted>)"
				if typ == "HMACMD5" {
					fact += "; parameter-provenance=bounded-csharp-hmac-v1"
				}
				hmac = appendUnique(hmac, fact)
			}
			if call == "ComputeHash" && len(a.operations[line]) == 0 {
				candidates = appendUnique(candidates, "HMAC.ComputeHash(<redacted>); receiver-unresolved=csharp-hmac-v1")
			}
			continue // No original HMAC key/data argument reaches any rule.
		}
		// Remove nested HMAC argument-bearing calls without losing another
		// independent primitive's observation or sharing its key/hash parameters.
		for _, span := range reverseCallSpans(fact) {
			if typ, _ := csharpHMACCallee(fact[span[0]:]); typ != "" {
				if end, ok := balancedCallEnd([]byte(fact), span[1]-1); ok {
					fact = fact[:span[0]] + "<opaque-crypto-call>" + fact[end:]
				}
			}
		}
		ordinary = appendUnique(ordinary, fact)
	}
	hmac = appendUnique(hmac, a.factories[line]...)
	hmac = appendUnique(hmac, a.operations[line]...)
	candidates = appendUnique(candidates, a.receiverCandidates[line]...)
	return ordinary, hmac, candidates
}

func reverseCallSpans(fact string) [][2]int {
	spans := cStyleCallStart.FindAllStringIndex(fact, -1)
	result := make([][2]int, 0, len(spans))
	for j := len(spans) - 1; j >= 0; j-- {
		result = append(result, [2]int{spans[j][0], spans[j][1]})
	}
	return result
}

func (a *csharpHMACAnalyzer) Analyze(line int, raw string) Line {
	l := a.base.Analyze(line, raw)
	l.Detector = strings.TrimSuffix(l.Detector, "-v2") + "-v3"
	ordinary, hmac, candidates := a.projected(line, raw)
	l.Facts = append(ordinary, hmac...)
	l.Facts = append(l.Facts, candidates...)
	l.Searchable = strings.Join(l.Facts, " ")
	if len(l.Facts) > 0 {
		l.Kind = "code"
	}
	if len(a.operations[line]) > 0 {
		l.Confidence = "MEDIUM"
	}
	return l
}
func (a *csharpHMACAnalyzer) RuleFacts(line int, rule string) ([]string, bool) {
	ordinary, hmac, candidates := a.projected(line, "")
	if rule == "hmac" {
		return append([]string(nil), hmac...), true
	}
	if rule == "csharp-unresolved-hmac-call" {
		return append([]string(nil), candidates...), true
	}
	return append([]string(nil), ordinary...), true
}
func (a *csharpHMACAnalyzer) AllowsRule(line int, rule string) bool {
	facts, _ := a.RuleFacts(line, rule)
	return len(facts) > 0
}
