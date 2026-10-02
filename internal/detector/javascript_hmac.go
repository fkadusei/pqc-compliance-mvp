package detector

import (
	"regexp"
	"strings"
)

// These are candidate crypto-use facts, not proof of the hash, key, or HMAC
// security strength. The same-file constructor is admitted only when its
// executable implementation contains both standard HMAC pad operations.
var (
	jsHMACDefinition = regexp.MustCompile(`\bfunction\s+Hmac\s*\(`)
	jsHMACInnerPad   = regexp.MustCompile(`\b_ipad\b`)
	jsHMACOuterPad   = regexp.MustCompile(`\b_opad\b`)
	jsHMACPad36      = regexp.MustCompile(`\^\s*0[xX]36\b`)
	jsHMACPad5C      = regexp.MustCompile(`(?i)\^\s*0x5c\b`)
	jsHMACOpenBrace  = regexp.MustCompile(`^\s*\{`)
	jsHMACNewPrefix  = regexp.MustCompile(`\bnew\s+$`)
	jsHMACNodeName   = regexp.MustCompile(`(?m)^[ \t]*const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['"](?:node:)?crypto['"]\s*\)|^[ \t]*import\s+(?:\*\s+as\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+['"](?:node:)?crypto['"]`)
	jsHMACNodeNamed  = regexp.MustCompile(`(?ms)^[ \t]*const\s*\{([^}]*)\}\s*=\s*require\(\s*['"](?:node:)?crypto['"]\s*\)|^[ \t]*import\s*\{([^}]*)\}\s*from\s*['"](?:node:)?crypto['"]`)
	jsHMACHashName   = regexp.MustCompile(`(?i)^(?:md5|sha-?\d+|rmd160|ripemd160|blake2[bs]?)$`)
)

type jsHMACContext struct {
	localHMAC bool
	nodeNames map[string]bool
}

func newJSHMACContext(sanitized []byte) jsHMACContext {
	codeOnly := maskCStyleStrings(sanitized)
	ctx := jsHMACContext{nodeNames: map[string]bool{}}
	ctx.localHMAC = boundedJSHMACImplementation(codeOnly)
	for _, match := range jsHMACNodeName.FindAllSubmatchIndex(sanitized, -1) {
		if !jsHMACExecutableBinding(sanitized, codeOnly, match[0], match[1]) {
			continue // an apparent import inside a string or template literal
		}
		name := captureJSHMACName(sanitized, match, 2, 4)
		if name != "" {
			ctx.nodeNames[name+".createHmac"] = true
		}
	}
	for _, match := range jsHMACNodeNamed.FindAllSubmatchIndex(sanitized, -1) {
		if !jsHMACExecutableBinding(sanitized, codeOnly, match[0], match[1]) {
			continue
		}
		block := captureJSHMACName(sanitized, match, 2, 4)
		for _, part := range strings.Split(block, ",") {
			fields := strings.Fields(strings.ReplaceAll(part, ":", " "))
			if len(fields) > 0 && fields[0] == "createHmac" {
				name := "createHmac"
				if len(fields) == 2 {
					name = fields[1]
				} else if len(fields) == 3 && fields[1] == "as" {
					name = fields[2]
				}
				if validJSHMACIdentifier(name) {
					ctx.nodeNames[name] = true
				}
			}
		}
	}
	return ctx
}

func jsHMACExecutableBinding(source, codeOnly []byte, start, end int) bool {
	for i := start; i < end; i++ {
		if source[i] != ' ' && source[i] != '\t' && source[i] != '\n' && source[i] != '\r' {
			return codeOnly[i] == source[i]
		}
	}
	return false
}

func boundedJSHMACImplementation(code []byte) bool {
	for _, location := range jsHMACDefinition.FindAllIndex(code, -1) {
		openParen := location[1] - 1
		closeParen, ok := balancedCallEnd(code, openParen)
		if !ok || closeParen >= len(code) || !jsHMACOpenBrace.Match(code[closeParen:]) {
			continue
		}
		bodyStart := closeParen + strings.IndexByte(string(code[closeParen:]), '{')
		depth, end := 0, bodyStart
		for ; end < len(code) && end-bodyStart <= 16*1024; end++ {
			switch code[end] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					body := code[bodyStart:end]
					if jsHMACInnerPad.Match(body) && jsHMACOuterPad.Match(body) && jsHMACPad36.Match(body) && jsHMACPad5C.Match(body) {
						return true
					}
				}
			}
			if depth == 0 {
				break
			}
		}
	}
	return false
}

func captureJSHMACName(source []byte, indexes []int, first, second int) string {
	for _, i := range []int{first, second} {
		if indexes[i] >= 0 {
			return string(source[indexes[i]:indexes[i+1]])
		}
	}
	return ""
}

var jsHMACIdentifier = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

func validJSHMACIdentifier(name string) bool { return jsHMACIdentifier.MatchString(name) }

func (c jsHMACContext) callFact(callee string, constructed bool, call []byte) string {
	callee = spaceAroundDot.ReplaceAllString(strings.TrimSpace(callee), ".")
	argument := jsHMACPublicHashArgument(call)
	if constructed && c.localHMAC && callee == "Hmac" {
		return "hmac.new(" + argument + ")"
	}
	if !constructed && c.nodeNames[callee] {
		return "crypto.createHmac(" + argument + ")"
	}
	return ""
}

func jsHMACPublicHashArgument(call []byte) string {
	open := strings.IndexByte(string(call), '(')
	if open < 0 {
		return ""
	}
	arg := strings.TrimSpace(string(call[open+1:]))
	if len(arg) < 3 || arg[0] != '\'' && arg[0] != '"' {
		return ""
	}
	close := strings.IndexByte(arg[1:], arg[0])
	if close < 0 {
		return ""
	}
	tail := strings.TrimSpace(arg[close+2:])
	if len(tail) == 0 || tail[0] != ',' && tail[0] != ')' {
		return "" // a concatenation or expression is not a literal algorithm
	}
	hash := arg[1 : close+1]
	if !jsHMACHashName.MatchString(hash) {
		return ""
	}
	return `"` + strings.ToLower(hash) + `"`
}

func (c jsHMACContext) lexicalFacts(source, codeOnly []byte) map[int][]string {
	facts := map[int][]string{}
	for _, span := range cStyleCallStart.FindAllIndex(codeOnly, -1) {
		start := span[0]
		callee := string(codeOnly[start : span[1]-1])
		prefix := codeOnly[max(0, start-32):start]
		constructed := jsHMACNewPrefix.Match(prefix)
		end, ok := balancedCallEnd(codeOnly, span[1]-1)
		if !ok || end-start > 16*1024 {
			continue
		}
		if fact := c.callFact(callee, constructed, source[start:end]); fact != "" {
			line := 1 + strings.Count(string(codeOnly[:start]), "\n")
			facts[line] = appendUnique(facts[line], fact)
		}
	}
	return facts
}
