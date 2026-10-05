package detector

import (
	"bytes"
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type cStyleAnalyzer struct {
	lines     []string
	facts     map[int][]string
	hmacFacts map[int][]string
	hmacOnly  bool
	detector  string
	callOnly  bool
}

func newCStyleAnalyzer(extension string, source []byte) (Analyzer, bool) {
	if len(source) == 0 {
		return nil, false
	}
	sanitized, ok := sanitizeCStyle(source)
	if !ok {
		return nil, false
	}
	searchable := sanitized
	if extension == ".js" || extension == ".jsx" {
		searchable = maskJSQuotedData(sanitized)
	}
	localTypes := map[string]bool{}
	javaImports := map[string]bool{}
	if extension == ".java" || extension == ".cs" {
		searchable = maskCStyleStrings(sanitized)
		if extension == ".java" {
			searchable = maskJavaStrings(sanitized)
		}
		localTypes = localCryptoTypes(extension, searchable)
		if extension == ".java" {
			javaImports = javaCryptoImports(searchable)
		}
	}
	aliases := map[string]string{}
	detector := "javascript-lexical-v1"
	switch extension {
	case ".java":
		detector = "java-lexical-v2"
		aliases = javaAliases(string(searchable), localTypes, javaImports)
	case ".js", ".jsx", ".ts", ".tsx":
		aliases = javaScriptAliases(string(sanitized))
		if extension == ".js" || extension == ".jsx" {
			removeLegacyJSJWTBindings(aliases)
		}
	case ".cs":
		detector = "csharp-lexical-v2"
		aliases = csharpAliases(string(searchable), localTypes)
	case ".rs":
		detector = "rust-lexical-v1"
	case ".c", ".cc", ".cpp", ".h", ".hpp":
		detector = "c-family-lexical-v2"
		aliases = cFamilyAliases(string(sanitized))
		searchable = maskCStyleStrings(sanitized)
	default:
		detector = "c-family-lexical-v1"
	}
	facts := extractCStyleCallFacts(sanitized, searchable, aliases, extension, localTypes, javaImports)
	var hmacFacts map[int][]string
	hmacOnly := extension == ".js" || extension == ".jsx"
	if hmacOnly {
		detector = "javascript-lexical-v4"
		hmacFacts = newJSHMACContext(sanitized).lexicalFacts(sanitized, maskCStyleStrings(sanitized))
		for line, admitted := range hmacFacts {
			facts[line] = appendUnique(facts[line], admitted...)
		}
	}
	return &cStyleAnalyzer{lines: strings.Split(string(searchable), "\n"), facts: facts, hmacFacts: hmacFacts, hmacOnly: hmacOnly, detector: detector, callOnly: extension == ".java" || extension == ".cs"}, true
}

func (a *cStyleAnalyzer) AllowsRule(line int, ruleID string) bool {
	return !a.hmacOnly || ruleID != "hmac" || len(a.hmacFacts[line]) > 0
}

func (a *cStyleAnalyzer) RuleFacts(line int, ruleID string) ([]string, bool) {
	if a.hmacOnly && ruleID == "hmac" {
		return append([]string(nil), a.hmacFacts[line]...), true
	}
	return nil, false
}

func (a *cStyleAnalyzer) Analyze(number int, raw string) Line {
	searchable := raw
	facts := a.facts[number]
	if number > 0 && number <= len(a.lines) {
		searchable = a.lines[number-1]
	}
	if a.callOnly {
		searchable = strings.Join(a.facts[number], " ")
	}
	if a.hmacOnly && len(a.hmacFacts[number]) > 0 {
		facts = a.hmacFacts[number]
		searchable = strings.Join(facts, " ") // no key argument in any rule's evidence on this line
	}
	kind := "code"
	if strings.TrimSpace(searchable) == "" {
		searchable = ""
		kind = "syntax-filtered"
	}
	return Line{Number: number, Raw: raw, Searchable: searchable, Kind: kind, Confidence: "MEDIUM", Detector: a.detector, Facts: facts}
}

func sanitizeCStyle(source []byte) ([]byte, bool) {
	out := append([]byte(nil), source...)
	const (
		code = iota
		lineComment
		blockComment
		singleQuote
		doubleQuote
		templateQuote
	)
	state := code
	escaped := false
	for i := 0; i < len(source); i++ {
		b := source[i]
		switch state {
		case code:
			if b == '/' && i+1 < len(source) && source[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = lineComment
			} else if b == '/' && i+1 < len(source) && source[i+1] == '*' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = blockComment
			} else if b == '\'' {
				state = singleQuote
			} else if b == '"' {
				state = doubleQuote
			} else if b == '`' {
				state = templateQuote
			}
		case lineComment:
			if b == '\n' || b == '\r' {
				state = code
			} else {
				out[i] = ' '
			}
		case blockComment:
			if b == '*' && i+1 < len(source) && source[i+1] == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = code
			} else if b != '\n' && b != '\r' {
				out[i] = ' '
			}
		case singleQuote, doubleQuote, templateQuote:
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if (state == singleQuote && b == '\'') || (state == doubleQuote && b == '"') || (state == templateQuote && b == '`') {
				state = code
			}
		}
	}
	return out, state != blockComment && state != singleQuote && state != doubleQuote && state != templateQuote
}

var cStyleCallStart = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*\s*\(`)

func extractCStyleCallFacts(source, searchable []byte, aliases map[string]string, extension string, localTypes, javaImports map[string]bool) map[int][]string {
	facts := map[int][]string{}
	for _, span := range cStyleCallStart.FindAllIndex(searchable, -1) {
		start := span[0]
		callee := string(searchable[start : span[1]-1])
		if unattributedCryptoCall(extension, callee, localTypes, javaImports) {
			blankCStyleRange(searchable, start, span[1]-1)
			continue
		}
		end, ok := balancedCallEnd(source, span[1]-1)
		if !ok || end-start > 16*1024 {
			continue
		}
		factSource := string(source[start:end])
		if openSSLSourceExtension(extension) {
			factSource = redactOpenSSLFactStrings(factSource)
		}
		fact := normalizeCStyleCallFact(factSource, aliases)
		if extension == ".js" || extension == ".jsx" {
			open := strings.IndexByte(fact, '(')
			if open < 0 || !javaScriptCryptoCallee(strings.TrimSpace(fact[:open])) {
				continue
			}
		}
		if extension == ".java" || extension == ".cs" {
			open := strings.IndexByte(fact, '(')
			if open < 0 || !boundCStyleCryptoCallee(extension, strings.TrimSpace(fact[:open])) {
				continue
			}
		}
		line := 1 + strings.Count(string(source[:start]), "\n")
		facts[line] = appendUnique(facts[line], fact)
	}
	return facts
}

func maskJSQuotedData(source []byte) []byte {
	tokens, err := tokenizeJSModule(context.Background(), source)
	if err != nil {
		return maskCStyleStrings(source)
	}
	out := append([]byte(nil), source...)
	for _, t := range tokens {
		if t.kind == 's' && !(source[t.offset] == '`' && bytes.Contains(source[t.offset:t.end], []byte("${"))) {
			blankCStyleRange(out, t.offset, t.end)
		}
	}
	return out
}

// Shared executable-call vocabulary; package/runtime ownership still requires
// the relevant bounded source resolver, not this syntactic candidate filter.
func javaScriptCryptoCallee(canonical string) bool {
	lower := strings.ToLower(canonical)
	if lower == "math.random" || lower == "buffer.alloc" {
		return true
	}
	if strings.HasPrefix(lower, "crypto.") || strings.Contains(lower, ".crypto.") || strings.Contains(lower, "subtle.") || strings.HasPrefix(lower, "jose.") {
		return true
	}
	for _, api := range []string{"signjwt", "jwtverify", "compactencrypt", "flattenedencrypt", "compactsign", "flattensign"} {
		if strings.Contains(lower, api) {
			return true
		}
	}
	last := lower
	if dot := strings.LastIndex(last, "."); dot >= 0 {
		last = last[dot+1:]
	}
	for _, api := range []string{"generatekeypair", "generatekeypairsync", "generatesecret", "createprivatekey", "createpublickey", "createecdh", "diffiehellman", "createcipheriv", "createdecipheriv", "createsign", "createverify", "publicencrypt", "privatedecrypt", "privateencrypt", "publicdecrypt", "derivebits", "derivekey", "importkey", "signjwt", "jwtverify", "compactencrypt", "flattenedencrypt", "compactsign", "flattensign"} {
		if last == api {
			return true
		}
	}
	return false
}

func removeLegacyJSJWTBindings(aliases map[string]string) {
	for name, value := range aliases {
		if value == "jsonwebtoken" {
			delete(aliases, name)
		}
	}
}

func boundCStyleCryptoCallee(extension, callee string) bool {
	name := strings.TrimSpace(strings.TrimPrefix(callee, "new "))
	name = spaceAroundDot.ReplaceAllString(name, ".")
	if extension == ".cs" {
		return nativeCSharpCryptoCallee(name)
	}
	parts := strings.Split(name, ".")
	if len(parts) == 1 {
		return javaCryptoType(parts[0])
	}
	return javaCryptoType(parts[0]) || javaCryptoType(parts[len(parts)-2])
}

// The lexical path matches call starts only in executable text. Arguments are
// still taken from the bounded original call so algorithm literals survive.
// This is not a Java/C# compiler or project-wide name resolver.
func maskCStyleStrings(source []byte) []byte {
	out := append([]byte(nil), source...)
	var quote byte
	escaped := false
	for i, b := range source {
		if quote != 0 {
			if b != '\n' && b != '\r' {
				out[i] = ' '
			}
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == quote {
				quote = 0
			}
			continue
		}
		if b == '\'' || b == '"' || b == '`' {
			quote = b
			out[i] = ' '
		}
	}
	return out
}

// Java text blocks are opaque too, even when they contain quotes and fake calls.
// Preserve offsets/newlines so neither import analysis nor fallback can read
// documentation inside a string as executable code.
func maskJavaStrings(source []byte) []byte {
	out := append([]byte(nil), source...)
	for i := 0; i < len(source); i++ {
		quote := source[i]
		if quote != '"' && quote != '\'' {
			continue
		}
		start := i
		triple := quote == '"' && i+2 < len(source) && source[i+1] == '"' && source[i+2] == '"'
		if triple {
			i += 3
		} else {
			i++
		}
		for i < len(source) {
			if source[i] == '\\' {
				i += 2
				continue
			}
			if triple {
				if i+2 < len(source) && source[i] == '"' && source[i+1] == '"' && source[i+2] == '"' {
					i += 3
					break
				}
			} else if source[i] == quote {
				i++
				break
			}
			i++
		}
		if i > len(source) {
			i = len(source)
		}
		for j := start; j < i; j++ {
			if source[j] != '\n' && source[j] != '\r' {
				out[j] = ' '
			}
		}
		i--
	}
	return out
}

var localTypeDeclaration = regexp.MustCompile(`\b(?:class|interface|enum|record|struct)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)

func localCryptoTypes(extension string, source []byte) map[string]bool {
	types := map[string]bool{}
	for _, match := range localTypeDeclaration.FindAllSubmatch(source, -1) {
		name := string(match[1])
		if extension == ".cs" && csharpCryptoType(name) || extension == ".java" && javaCryptoType(name) {
			types[name] = true
		}
	}
	return types
}

func javaCryptoType(name string) bool {
	switch name {
	case "KeyPairGenerator", "KeyAgreement", "Cipher", "Signature", "MessageDigest", "Mac", "KeyGenerator", "KeyFactory", "SecretKeyFactory", "AlgorithmParameters", "KeyStore", "SecureRandom", "Random":
		return true
	default:
		return false
	}
}

func javaCryptoPackage(name string) string {
	switch name {
	case "KeyPairGenerator", "Signature", "MessageDigest", "KeyFactory", "AlgorithmParameters", "KeyStore", "SecureRandom":
		return "java.security"
	case "KeyAgreement", "Cipher", "Mac", "KeyGenerator", "SecretKeyFactory":
		return "javax.crypto"
	case "Random":
		return "java.util"
	default:
		return ""
	}
}

var javaExplicitImport = regexp.MustCompile(`\bimport\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;`)

func javaCryptoImports(source []byte) map[string]bool {
	imports, seen := map[string]bool{}, map[string]bool{}
	for _, match := range javaExplicitImport.FindAllSubmatch(source, -1) {
		qualified := string(match[1])
		dot := strings.LastIndexByte(qualified, '.')
		if dot < 0 {
			continue
		}
		name := qualified[dot+1:]
		if !javaCryptoType(name) {
			continue
		}
		valid := qualified[:dot] == javaCryptoPackage(name)
		if seen[name] {
			imports[name] = false // Duplicate/conflicting imports are ambiguous.
		} else {
			imports[name] = valid
			seen[name] = true
		}
	}
	return imports
}

func unattributedCryptoCall(extension, callee string, localTypes, javaImports map[string]bool) bool {
	if localCryptoCall(extension, callee, localTypes) {
		return true
	}
	if extension != ".java" {
		return false
	}
	canonical := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(callee), "new "))
	canonical = spaceAroundDot.ReplaceAllString(canonical, ".")
	segments := strings.Split(canonical, ".")
	if len(segments) == 1 && javaCryptoType(segments[0]) {
		return !javaImports[segments[0]]
	}
	if len(segments) < 2 {
		return false
	}
	typeIndex := len(segments) - 2
	if javaCryptoType(segments[0]) {
		return !javaImports[segments[0]]
	}
	if javaCryptoType(segments[typeIndex]) {
		return strings.Join(segments[:typeIndex], ".") != javaCryptoPackage(segments[typeIndex])
	}
	return false
}

func localCryptoCall(extension, callee string, localTypes map[string]bool) bool {
	if extension != ".java" && extension != ".cs" || len(localTypes) == 0 {
		return false
	}
	canonical := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(callee), "new "))
	canonical = spaceAroundDot.ReplaceAllString(canonical, ".")
	first := canonical
	if dot := strings.IndexByte(first, '.'); dot >= 0 {
		first = first[:dot]
	}
	return localTypes[first]
}

func blankCStyleRange(source []byte, start, end int) {
	for i := start; i < end; i++ {
		if source[i] != '\n' && source[i] != '\r' {
			source[i] = ' '
		}
	}
}

var (
	spaceAfterOpenParen   = regexp.MustCompile(`\(\s+`)
	spaceBeforeCloseParen = regexp.MustCompile(`\s+\)`)
	spaceAroundDot        = regexp.MustCompile(`\s*\.\s*`)
)

func normalizeCStyleCallFact(source string, aliases map[string]string) string {
	fact := strings.Join(strings.Fields(source), " ")
	fact = replaceAliases(fact, aliases)
	fact = spaceAfterOpenParen.ReplaceAllString(fact, "(")
	fact = spaceBeforeCloseParen.ReplaceAllString(fact, ")")
	fact = spaceAroundDot.ReplaceAllString(fact, ".")
	return fact
}

func replaceAliases(value string, aliases map[string]string) string {
	keys := make([]string, 0, len(aliases))
	for alias := range aliases {
		keys = append(keys, alias)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) == len(keys[j]) {
			return keys[i] < keys[j]
		}
		return len(keys[i]) > len(keys[j])
	})
	for _, alias := range keys {
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(alias) + `\b`)
		value = re.ReplaceAllString(value, aliases[alias])
	}
	return value
}

func balancedCallEnd(source []byte, open int) (int, bool) {
	depth := 0
	var quote byte
	escaped := false
	for i := open; i < len(source); i++ {
		b := source[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
			} else if b == quote {
				quote = 0
			}
			continue
		}
		if b == '\'' || b == '"' || b == '`' {
			quote = b
			continue
		}
		if b == '(' {
			depth++
		} else if b == ')' {
			depth--
			if depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

func javaAliases(source string, localTypes, javaImports map[string]bool) map[string]string {
	aliases := map[string]string{}
	staticImport := regexp.MustCompile(`(?m)^\s*import\s+static\s+([A-Za-z0-9_.]+)\.([A-Za-z_$][A-Za-z0-9_$]*)\.([A-Za-z_$][A-Za-z0-9_$]*)\s*;`)
	for _, match := range staticImport.FindAllStringSubmatch(source, -1) {
		if javaCryptoType(match[2]) && match[1] == javaCryptoPackage(match[2]) && !localTypes[match[2]] {
			aliases[match[3]] = match[2] + "." + match[3]
		}
	}
	typedVariable := regexp.MustCompile(`\b(KeyPairGenerator|KeyAgreement|Cipher|Signature|MessageDigest|Mac|KeyFactory|SecretKeyFactory|AlgorithmParameters|KeyStore|SecureRandom|Random)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
	for _, match := range typedVariable.FindAllStringSubmatch(source, -1) {
		if !localTypes[match[1]] && javaImports[match[1]] {
			aliases[match[2]] = match[1]
		}
	}
	return aliases
}

func javaScriptAliases(source string) map[string]string {
	aliases := map[string]string{}
	defaultImport := regexp.MustCompile(`(?m)\bimport\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+["'](?:node:)?crypto["']`)
	namespaceImport := regexp.MustCompile(`(?m)\bimport\s+\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+["'](?:node:)?crypto["']`)
	requireImport := regexp.MustCompile(`(?m)\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*["'](?:node:)?crypto["']\s*\)`)
	namedImports := regexp.MustCompile(`(?ms)\bimport\s*\{([^}]*)\}\s*from\s*["'](?:node:)?crypto["']`)
	destructuredRequire := regexp.MustCompile(`(?ms)\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*["'](?:node:)?crypto["']\s*\)`)
	for _, re := range []*regexp.Regexp{defaultImport, namespaceImport, requireImport} {
		for _, match := range re.FindAllStringSubmatch(source, -1) {
			aliases[match[1]] = "crypto"
		}
	}
	for _, block := range namedImports.FindAllStringSubmatch(source, -1) {
		addJavaScriptNamedAliases(aliases, block[1], "as")
	}
	for _, block := range destructuredRequire.FindAllStringSubmatch(source, -1) {
		addJavaScriptNamedAliases(aliases, block[1], ":")
	}
	addJavaScriptLibraryAliases(aliases, source)
	return aliases
}

func csharpAliases(source string, localTypes map[string]bool) map[string]string {
	aliases := map[string]string{}
	usingAlias := regexp.MustCompile(`(?m)^\s*using\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:global::)?System\.Security\.Cryptography\.([A-Za-z_][A-Za-z0-9_]*)\s*;`)
	for _, match := range usingAlias.FindAllStringSubmatch(source, -1) {
		target := match[2]
		if dot := strings.LastIndex(target, "."); dot >= 0 {
			target = target[dot+1:]
		}
		if csharpCryptoType(target) {
			aliases[match[1]] = target
		}
	}
	typedVariable := regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	for _, match := range typedVariable.FindAllStringSubmatch(source, -1) {
		if target, ok := csharpAliasTarget(match[1], aliases, localTypes); ok {
			aliases[match[2]] = target
		}
	}
	inferredVariable := regexp.MustCompile(`\bvar\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:new\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*\.|\s*\()`)
	for _, match := range inferredVariable.FindAllStringSubmatch(source, -1) {
		if target, ok := csharpAliasTarget(match[2], aliases, localTypes); ok {
			aliases[match[1]] = target
		}
	}
	return aliases
}

func csharpAliasTarget(value string, aliases map[string]string, localTypes map[string]bool) (string, bool) {
	if target, ok := aliases[value]; ok && csharpCryptoType(target) {
		return target, true
	}
	return value, !localTypes[value] && csharpCryptoType(value)
}

func csharpCryptoType(value string) bool {
	if csharpHashDigest(value) != "" || csharpHMACType(value) {
		return true
	}
	switch value {
	case "RSA", "ECDsa", "ECDiffieHellman", "ECDiffieHellmanCng", "AesGcm", "RSACng", "RSACryptoServiceProvider", "ECDsaCng", "Rfc2898DeriveBytes", "RandomNumberGenerator", "RNGCryptoServiceProvider", "Random", "HMAC", "HMACMD5", "HMACSHA1", "HMACSHA256", "HMACSHA384", "HMACSHA512", "HashAlgorithm", "MD5", "SHA1", "SHA256", "SHA384", "SHA512":
		return true
	default:
		lower := strings.ToLower(value)
		return strings.Contains(lower, "mlkem") || strings.Contains(lower, "ml_kem") || strings.Contains(lower, "mldsa") || strings.Contains(lower, "ml_dsa")
	}
}

func nativeCSharpCryptoCallee(callee string) bool {
	name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(callee), "new "))
	name = strings.TrimPrefix(name, "global::")
	segments := strings.Split(name, ".")
	if len(segments) > 1 && segments[0] == "System" {
		if len(segments) < 4 || strings.Join(segments[:3], ".") != "System.Security.Cryptography" {
			return false
		}
		segments = segments[3:]
	}
	if len(segments) == 0 {
		return false
	}
	typeName := strings.TrimSuffix(segments[0], "?")
	if generic := strings.IndexByte(typeName, '<'); generic >= 0 {
		typeName = typeName[:generic]
	}
	return csharpCryptoType(typeName)
}

var (
	cStringAssignment = regexp.MustCompile(`(?ms)\b(?:static\s+)?(?:const\s+)?char\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*((?:"(?:\\.|[^"\\])*"\s*)+);`)
	cStringLiteral    = regexp.MustCompile(`"(?:\\.|[^"\\])*"`)
)

func cFamilyAliases(source string) map[string]string {
	aliases := map[string]string{}
	for _, match := range cStringAssignment.FindAllStringSubmatch(source, -1) {
		if len(match[2]) > 4*1024 {
			continue
		}
		var value strings.Builder
		valid := true
		for _, literal := range cStringLiteral.FindAllString(match[2], -1) {
			decoded, err := strconv.Unquote(literal)
			if err != nil {
				valid = false
				break
			}
			value.WriteString(decoded)
		}
		if valid && safeCryptoLiteral(value.String()) {
			aliases[match[1]] = strconv.Quote(value.String())
		}
	}
	return aliases
}

func safeCryptoLiteral(raw string) bool {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, "'\"`")
	if value == "" || len(value) > 512 {
		return false
	}
	if len(value) <= 96 && safeCryptoLiteralPattern.MatchString(value) {
		return true
	}
	parts := strings.Split(value, ":")
	if len(parts) < 2 || len(parts) > 32 {
		return false
	}
	for _, part := range parts {
		if !safeCryptoLiteralPattern.MatchString(part) && !safeTLSCipherTokenPattern.MatchString(part) {
			return false
		}
	}
	return true
}

var safeCryptoLiteralPattern = regexp.MustCompile(`(?i)^(?:rsa|dsa|ec|dh|ecdh|ecdsa|x25519|ed25519|p-(?:192|224|256|384|521)|prime(?:192|256)v1|secp[0-9a-z]+|nistp\d+|aes(?:-\d+)?-(?:gcm|cbc|ecb)|aes/(?:gcm|cbc|ecb)/(?:nopadding|pkcs5padding|pkcs7padding)|des(?:ede)?(?:/(?:cbc|ecb)/(?:nopadding|pkcs5padding|pkcs7padding))?|3des|tripledes|rc4|arcfour|md5|sha-?\d+|hmacsha\d+|pbkdf2withhmacsha\d+|sha\d+with(?:rsa|dsa)|rsa/ecb/oaepwithsha-\d+andmgf1padding|rsa-(?:oaep|pss)|ecdhe-(?:rsa|ecdsa)|ml[-_]?(?:kem|dsa)(?:[-_]?\d+)?|x25519mlkem\d+|kyber\d*|dilithium\d*|sphincs[0-9a-z_+.-]*|rs(?:256|384|512)|es(?:256|384|512)|eddsa|pkcs\d+)$`)
var safeTLSCipherTokenPattern = regexp.MustCompile(`(?i)^(?:tls_)?(?:(?:ecdhe|dhe)-(?:rsa|ecdsa)-)?(?:aes(?:128|256)-(?:gcm|cbc)-sha(?:256|384)|chacha20-poly1305-sha256)$`)

func addJavaScriptLibraryAliases(aliases map[string]string, source string) {
	defaultOrNamespace := regexp.MustCompile(`(?m)\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s+from\s+["'](jsonwebtoken|jose)["']`)
	requireImport := regexp.MustCompile(`(?m)\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*["'](jsonwebtoken|jose)["']\s*\)`)
	for _, re := range []*regexp.Regexp{defaultOrNamespace, requireImport} {
		for _, match := range re.FindAllStringSubmatch(source, -1) {
			aliases[match[1]] = match[2]
		}
	}
	namedImports := regexp.MustCompile(`(?ms)\bimport\s*\{([^}]*)\}\s*from\s*["']jose["']`)
	for _, block := range namedImports.FindAllStringSubmatch(source, -1) {
		for _, item := range strings.Split(block[1], ",") {
			fields := strings.Fields(strings.TrimSpace(item))
			switch {
			case len(fields) == 1 && validCStyleIdentifier(fields[0]):
				aliases[fields[0]] = "jose." + fields[0]
			case len(fields) == 3 && fields[1] == "as" && validCStyleIdentifier(fields[0]) && validCStyleIdentifier(fields[2]):
				aliases[fields[2]] = "jose." + fields[0]
			}
		}
	}
}

func addJavaScriptNamedAliases(aliases map[string]string, block, separator string) {
	for _, item := range strings.Split(block, ",") {
		fields := strings.Fields(strings.TrimSpace(item))
		if len(fields) == 1 && validCStyleIdentifier(fields[0]) {
			aliases[fields[0]] = "crypto." + fields[0]
			continue
		}
		if separator == "as" && len(fields) == 3 && fields[1] == "as" && validCStyleIdentifier(fields[0]) && validCStyleIdentifier(fields[2]) {
			aliases[fields[2]] = "crypto." + fields[0]
			continue
		}
		if separator == ":" {
			parts := strings.Split(strings.TrimSpace(item), ":")
			if len(parts) == 2 {
				name, alias := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
				if validCStyleIdentifier(name) && validCStyleIdentifier(alias) {
					aliases[alias] = "crypto." + name
				}
			}
		}
	}
}

var cStyleIdentifier = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

func validCStyleIdentifier(value string) bool { return cStyleIdentifier.MatchString(value) }
