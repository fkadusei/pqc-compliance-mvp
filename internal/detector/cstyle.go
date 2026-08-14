package detector

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type cStyleAnalyzer struct {
	lines    []string
	facts    map[int][]string
	detector string
}

func newCStyleAnalyzer(extension string, source []byte) (Analyzer, bool) {
	if len(source) == 0 {
		return nil, false
	}
	sanitized, ok := sanitizeCStyle(source)
	if !ok {
		return nil, false
	}
	aliases := map[string]string{}
	detector := "javascript-lexical-v1"
	switch extension {
	case ".java":
		detector = "java-lexical-v1"
		aliases = javaAliases(string(sanitized))
	case ".js", ".jsx", ".ts", ".tsx":
		aliases = javaScriptAliases(string(sanitized))
	case ".cs":
		detector = "csharp-lexical-v1"
	case ".rs":
		detector = "rust-lexical-v1"
	case ".c", ".cc", ".cpp", ".h", ".hpp":
		detector = "c-family-lexical-v1"
		aliases = cFamilyAliases(string(sanitized))
	default:
		detector = "c-family-lexical-v1"
	}
	return &cStyleAnalyzer{lines: strings.Split(string(sanitized), "\n"), facts: extractCStyleCallFacts(sanitized, aliases), detector: detector}, true
}

func (a *cStyleAnalyzer) Analyze(number int, raw string) Line {
	searchable := raw
	if number > 0 && number <= len(a.lines) {
		searchable = a.lines[number-1]
	}
	kind := "code"
	if strings.TrimSpace(searchable) == "" {
		searchable = ""
		kind = "syntax-filtered"
	}
	return Line{Number: number, Raw: raw, Searchable: searchable, Kind: kind, Confidence: "MEDIUM", Detector: a.detector, Facts: a.facts[number]}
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

func extractCStyleCallFacts(source []byte, aliases map[string]string) map[int][]string {
	facts := map[int][]string{}
	for _, span := range cStyleCallStart.FindAllIndex(source, -1) {
		start := span[0]
		end, ok := balancedCallEnd(source, span[1]-1)
		if !ok || end-start > 16*1024 {
			continue
		}
		fact := normalizeCStyleCallFact(string(source[start:end]), aliases)
		line := 1 + strings.Count(string(source[:start]), "\n")
		facts[line] = appendUnique(facts[line], fact)
	}
	return facts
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

func javaAliases(source string) map[string]string {
	aliases := map[string]string{}
	staticImport := regexp.MustCompile(`(?m)^\s*import\s+static\s+[A-Za-z0-9_.]+\.([A-Za-z_$][A-Za-z0-9_$]*)\.([A-Za-z_$][A-Za-z0-9_$]*)\s*;`)
	for _, match := range staticImport.FindAllStringSubmatch(source, -1) {
		aliases[match[2]] = match[1] + "." + match[2]
	}
	typedVariable := regexp.MustCompile(`\b(KeyPairGenerator|KeyAgreement|Cipher|Signature|MessageDigest|Mac|KeyFactory|SecretKeyFactory|AlgorithmParameters|KeyStore|SecureRandom|Random)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
	for _, match := range typedVariable.FindAllStringSubmatch(source, -1) {
		aliases[match[2]] = match[1]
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

func csharpAliases(source string) map[string]string {
	aliases := map[string]string{}
	usingAlias := regexp.MustCompile(`(?m)^\s*using\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:global::)?(?:System\.Security\.Cryptography\.)?([A-Za-z_][A-Za-z0-9_.]*)\s*;`)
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
		if target, ok := csharpAliasTarget(match[1], aliases); ok {
			aliases[match[2]] = target
		}
	}
	inferredVariable := regexp.MustCompile(`\bvar\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:new\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*\.|\s*\()`)
	for _, match := range inferredVariable.FindAllStringSubmatch(source, -1) {
		if target, ok := csharpAliasTarget(match[2], aliases); ok {
			aliases[match[1]] = target
		}
	}
	return aliases
}

func csharpAliasTarget(value string, aliases map[string]string) (string, bool) {
	if target, ok := aliases[value]; ok && csharpCryptoType(target) {
		return target, true
	}
	return value, csharpCryptoType(value)
}

func csharpCryptoType(value string) bool {
	switch value {
	case "RSA", "ECDsa", "ECDiffieHellman", "ECDiffieHellmanCng", "AesGcm", "RSACng", "RSACryptoServiceProvider", "ECDsaCng", "Rfc2898DeriveBytes", "RandomNumberGenerator", "Random", "HMACSHA1", "HMACSHA256", "HMACSHA384", "HMACSHA512":
		return true
	default:
		lower := strings.ToLower(value)
		return strings.Contains(lower, "mlkem") || strings.Contains(lower, "ml_kem") || strings.Contains(lower, "mldsa") || strings.Contains(lower, "ml_dsa")
	}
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
