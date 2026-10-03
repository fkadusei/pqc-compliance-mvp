//go:build cgo

package detector

import (
	"sort"
	"strings"

	tree_sitter "github.com/tree-sitter/go-tree-sitter"
	tree_sitter_c_sharp "github.com/tree-sitter/tree-sitter-c-sharp/bindings/go"
	tree_sitter_c "github.com/tree-sitter/tree-sitter-c/bindings/go"
	tree_sitter_cpp "github.com/tree-sitter/tree-sitter-cpp/bindings/go"
	tree_sitter_java "github.com/tree-sitter/tree-sitter-java/bindings/go"
	tree_sitter_javascript "github.com/tree-sitter/tree-sitter-javascript/bindings/go"
	tree_sitter_typescript "github.com/tree-sitter/tree-sitter-typescript/bindings/go"
)

const (
	maxNativeSyntaxNodes = 200_000
	maxNativeCallFacts   = 1_024
	maxNativeCallBytes   = 16 * 1024
	minNativeParseMicros = 250_000
	maxNativeParseMicros = 3_000_000
)

type nativeCStyleAnalyzer struct {
	lines     []string
	facts     map[int][]string
	hmacFacts map[int][]string
	hmacOnly  bool
	hmacLocal map[int]bool
	detector  string
	callOnly  bool
}

func newNativeCStyleAnalyzer(extension string, source []byte) (Analyzer, bool) {
	if len(source) == 0 {
		return nil, false
	}
	language, detectorName, ok := nativeLanguage(extension)
	if !ok {
		return nil, false
	}
	parser := tree_sitter.NewParser()
	if parser == nil {
		return nil, false
	}
	defer parser.Close()
	if err := parser.SetLanguage(language); err != nil {
		return nil, false
	}
	parser.SetTimeoutMicros(nativeParseBudgetMicros(len(source)))
	tree := parser.Parse(source, nil)
	if tree == nil {
		return nil, false
	}
	defer tree.Close()
	root := tree.RootNode()
	if root == nil || root.HasError() || root.DescendantCount() > maxNativeSyntaxNodes {
		return nil, false
	}

	filtered := append([]byte(nil), source...)
	aliasSource := source
	if sanitized, valid := sanitizeCStyle(source); valid {
		aliasSource = sanitized
	}
	localTypes := map[string]bool{}
	javaImports := map[string]bool{}
	if extension == ".java" || extension == ".cs" {
		codeOnly := maskCStyleStrings(aliasSource)
		if extension == ".java" {
			codeOnly = maskJavaStrings(aliasSource)
		}
		localTypes = localCryptoTypes(extension, codeOnly)
		if extension == ".java" {
			javaImports = javaCryptoImports(codeOnly)
		}
	}
	aliases := map[string]string{}
	switch {
	case extension == ".java":
		aliases = javaAliases(string(maskJavaStrings(aliasSource)), localTypes, javaImports)
	case nativeJavaScriptExtension(extension):
		aliases = javaScriptAliases(string(aliasSource))
	case extension == ".cs":
		aliases = csharpAliases(string(maskCStyleStrings(aliasSource)), localTypes)
	case nativeCFamilyExtension(extension):
		aliases = cFamilyAliases(string(aliasSource))
	}

	facts := map[int][]string{}
	hmacOnly := extension == ".js" || extension == ".jsx"
	hmacFacts := map[int][]string{}
	hmacLocal := map[int]bool{}
	var hmacContext jsHMACContext
	if hmacOnly {
		hmacContext = newJSHMACContext(aliasSource)
	}
	stack := []*tree_sitter.Node{root}
	callCount := 0
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		kind := node.Kind()
		if nativeCommentNode(kind) || nativeStringNode(extension, kind) {
			blankNativeNode(filtered, node)
			continue
		}
		if nativeCallNode(extension, kind) {
			callee := nativeCallCallee(extension, node, aliasSource)
			admittedHMAC := false
			if hmacOnly {
				constructed := kind == "new_expression"
				name := strings.TrimSpace(strings.TrimPrefix(callee, "new "))
				start, end := int(node.StartByte()), int(node.EndByte())
				if start >= 0 && start < end && end <= len(aliasSource) && end-start <= maxNativeCallBytes {
					if fact := hmacContext.callFact(name, constructed, aliasSource[start:end]); fact != "" {
						admittedHMAC = true
						line := int(node.StartPosition().Row) + 1
						hmacFacts[line] = appendUnique(hmacFacts[line], fact)
						facts[line] = appendUnique(facts[line], fact)
						if constructed {
							hmacLocal[line] = true
						}
						callCount++
						if callCount > maxNativeCallFacts {
							return nil, false
						}
					}
				}
			}
			if admittedHMAC {
				// Keep the minimal, key-free fact. Nested calls are still traversed.
			} else if unattributedCryptoCall(extension, callee, localTypes, javaImports) {
				blankLocalNativeCallee(filtered, node, extension)
				// A real nested call remains eligible for its own traversal.
			} else {
				canonicalCallee := replaceAliases(strings.Join(strings.Fields(callee), " "), aliases)
				if nativeCryptoCallee(extension, canonicalCallee) {
					start, end := int(node.StartByte()), int(node.EndByte())
					if start >= 0 && start < end && end <= len(aliasSource) && end-start <= maxNativeCallBytes {
						fact := nativeCallFact(node, aliasSource, aliases, extension)
						line := int(node.StartPosition().Row) + 1
						facts[line] = appendUnique(facts[line], fact)
						callCount++
						if callCount > maxNativeCallFacts {
							return nil, false
						}
					}
				}
			}
		}
		for i := node.ChildCount(); i > 0; i-- {
			if child := node.Child(i - 1); child != nil {
				stack = append(stack, child)
			}
		}
	}

	return &nativeCStyleAnalyzer{
		lines:     strings.Split(string(filtered), "\n"),
		facts:     facts,
		hmacFacts: hmacFacts,
		hmacOnly:  hmacOnly,
		hmacLocal: hmacLocal,
		detector:  detectorName,
		callOnly:  extension == ".java" || extension == ".cs",
	}, true
}

func (a *nativeCStyleAnalyzer) AllowsRule(line int, ruleID string) bool {
	return !a.hmacOnly || ruleID != "hmac" || len(a.hmacFacts[line]) > 0
}

func (a *nativeCStyleAnalyzer) RuleFacts(line int, ruleID string) ([]string, bool) {
	if a.hmacOnly && ruleID == "hmac" {
		return append([]string(nil), a.hmacFacts[line]...), true
	}
	return nil, false
}

func blankLocalNativeCallee(filtered []byte, node *tree_sitter.Node, extension string) {
	if extension == ".java" {
		if node.Kind() == "object_creation_expression" {
			blankNativeNode(filtered, node.ChildByFieldName("type"))
			return
		}
		blankNativeNode(filtered, node.ChildByFieldName("object"))
		blankNativeNode(filtered, node.ChildByFieldName("name"))
		return
	}
	if node.Kind() == "object_creation_expression" {
		blankNativeNode(filtered, node.ChildByFieldName("type"))
	} else {
		blankNativeNode(filtered, node.ChildByFieldName("function"))
	}
}

func nativeParseBudgetMicros(sourceBytes int) uint64 {
	budget := uint64(sourceBytes) + minNativeParseMicros
	if budget > maxNativeParseMicros {
		return maxNativeParseMicros
	}
	return budget
}

type nativeReplacement struct {
	start int
	end   int
	value string
}

func nativeCallFact(node *tree_sitter.Node, source []byte, aliases map[string]string, extension string) string {
	callStart, callEnd := int(node.StartByte()), int(node.EndByte())
	if callStart < 0 || callStart >= callEnd || callEnd > len(source) {
		return ""
	}
	fact := append([]byte(nil), source[callStart:callEnd]...)
	var replacements []nativeReplacement
	stack := []*tree_sitter.Node{node}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if nativeFactStringNode(extension, current.Kind()) {
			value := nativeNodeText(current, source)
			if !safeCryptoLiteral(value) {
				start, end := int(current.StartByte())-callStart, int(current.EndByte())-callStart
				if start >= 0 && start < end && end <= len(fact) {
					replacements = append(replacements, nativeReplacement{start: start, end: end, value: `"<redacted>"`})
				}
			}
			continue
		}
		for i := current.ChildCount(); i > 0; i-- {
			if child := current.Child(i - 1); child != nil {
				stack = append(stack, child)
			}
		}
	}
	sort.Slice(replacements, func(i, j int) bool { return replacements[i].start > replacements[j].start })
	for _, replacement := range replacements {
		updated := make([]byte, 0, len(fact)-(replacement.end-replacement.start)+len(replacement.value))
		updated = append(updated, fact[:replacement.start]...)
		updated = append(updated, replacement.value...)
		updated = append(updated, fact[replacement.end:]...)
		fact = updated
	}
	return normalizeCStyleCallFact(string(fact), aliases)
}

func nativeLanguage(extension string) (*tree_sitter.Language, string, bool) {
	switch extension {
	case ".c", ".h":
		return tree_sitter.NewLanguage(tree_sitter_c.Language()), "c-tree-sitter-v1", true
	case ".cc", ".cpp", ".hpp":
		return tree_sitter.NewLanguage(tree_sitter_cpp.Language()), "cpp-tree-sitter-v1", true
	case ".cs":
		return tree_sitter.NewLanguage(tree_sitter_c_sharp.Language()), "csharp-tree-sitter-v2", true
	case ".java":
		return tree_sitter.NewLanguage(tree_sitter_java.Language()), "java-tree-sitter-v2", true
	case ".js", ".jsx":
		return tree_sitter.NewLanguage(tree_sitter_javascript.Language()), "javascript-tree-sitter-v2", true
	case ".ts":
		return tree_sitter.NewLanguage(tree_sitter_typescript.LanguageTypescript()), "typescript-tree-sitter-v1", true
	case ".tsx":
		return tree_sitter.NewLanguage(tree_sitter_typescript.LanguageTSX()), "typescript-tree-sitter-v1", true
	default:
		return nil, "", false
	}
}

func (a *nativeCStyleAnalyzer) Analyze(number int, raw string) Line {
	facts := a.facts[number]
	if len(facts) == 0 {
		return Line{Number: number, Raw: raw, Kind: "syntax-filtered", Confidence: "HIGH", Detector: a.detector}
	}
	searchable := raw
	if number > 0 && number <= len(a.lines) {
		searchable = a.lines[number-1]
	}
	if a.callOnly {
		searchable = strings.Join(facts, " ")
	}
	if a.hmacOnly && len(a.hmacFacts[number]) > 0 {
		facts = a.hmacFacts[number]
		searchable = strings.Join(facts, " ") // no key argument in any rule's evidence on this line
	}
	confidence := "HIGH"
	if a.hmacLocal[number] {
		confidence = "MEDIUM" // same-file HMAC shape is a candidate, not type proof
	}
	return Line{
		Number:     number,
		Raw:        raw,
		Searchable: searchable,
		Kind:       "code",
		Confidence: confidence,
		Detector:   a.detector,
		Facts:      facts,
	}
}

func nativeCommentNode(kind string) bool {
	switch kind {
	case "comment", "line_comment", "block_comment":
		return true
	default:
		return false
	}
}

func nativeStringNode(extension, kind string) bool {
	switch {
	case extension == ".java":
		return kind == "string_literal" || kind == "character_literal"
	case nativeCFamilyExtension(extension):
		return kind == "string_literal" || kind == "char_literal" || kind == "concatenated_string"
	case extension == ".cs":
		return kind == "string_literal" || kind == "verbatim_string_literal" || kind == "raw_string_literal" || kind == "character_literal" ||
			kind == "string_content" || kind == "interpolation_quote" || kind == "interpolation_start" || kind == "escape_sequence"
	default:
		return kind == "string" || kind == "string_fragment" || kind == "regex"
	}
}

func nativeFactStringNode(extension, kind string) bool {
	return nativeStringNode(extension, kind) || extension == ".cs" && kind == "interpolated_string_expression"
}

func blankNativeNode(output []byte, node *tree_sitter.Node) {
	if node == nil {
		return
	}
	start, end := int(node.StartByte()), int(node.EndByte())
	if start < 0 || start >= len(output) {
		return
	}
	if end > len(output) {
		end = len(output)
	}
	for i := start; i < end; i++ {
		if output[i] != '\n' && output[i] != '\r' {
			output[i] = ' '
		}
	}
}

func nativeCallNode(extension, kind string) bool {
	switch {
	case extension == ".java":
		return kind == "method_invocation" || kind == "object_creation_expression"
	case nativeCFamilyExtension(extension):
		return kind == "call_expression"
	case extension == ".cs":
		return kind == "invocation_expression" || kind == "object_creation_expression"
	default:
		return kind == "call_expression" || kind == "new_expression"
	}
}

func nativeCallCallee(extension string, node *tree_sitter.Node, source []byte) string {
	if extension == ".java" {
		if node.Kind() == "object_creation_expression" {
			return nativeNodeText(node.ChildByFieldName("type"), source)
		}
		name := nativeNodeText(node.ChildByFieldName("name"), source)
		object := nativeNodeText(node.ChildByFieldName("object"), source)
		if object != "" {
			return object + "." + name
		}
		return name
	}
	if nativeCFamilyExtension(extension) {
		return nativeNodeText(node.ChildByFieldName("function"), source)
	}
	if extension == ".cs" {
		if node.Kind() == "object_creation_expression" {
			return "new " + nativeNodeText(node.ChildByFieldName("type"), source)
		}
		return nativeNodeText(node.ChildByFieldName("function"), source)
	}
	if node.Kind() == "new_expression" {
		return "new " + nativeNodeText(node.ChildByFieldName("constructor"), source)
	}
	return nativeNodeText(node.ChildByFieldName("function"), source)
}

func nativeNodeText(node *tree_sitter.Node, source []byte) string {
	if node == nil {
		return ""
	}
	start, end := int(node.StartByte()), int(node.EndByte())
	if start < 0 || start >= end || end > len(source) {
		return ""
	}
	return string(source[start:end])
}

func nativeCryptoCallee(extension, callee string) bool {
	canonical := strings.TrimSpace(strings.TrimPrefix(callee, "new "))
	lower := strings.ToLower(canonical)
	if lower == "" {
		return false
	}
	quantumNames := []string{"mlkem", "ml-kem", "mldsa", "ml-dsa", "kyber", "dilithium", "sphincs"}
	for _, name := range quantumNames {
		if strings.Contains(lower, name) {
			return true
		}
	}
	if extension == ".java" {
		if boundCStyleCryptoCallee(extension, canonical) {
			return true
		}
		for _, part := range strings.Split(lower, ".") {
			switch part {
			case "rsakey", "eckey", "ecdh", "ecdsa", "aesgcm", "aead":
				return true
			}
		}
		return false
	}
	if nativeCFamilyExtension(extension) {
		return nativeCFamilyCryptoCallee(lower)
	}
	if extension == ".cs" {
		return nativeCSharpCryptoCallee(canonical)
	}
	if lower == "math.random" || lower == "buffer.alloc" {
		return true
	}
	if strings.HasPrefix(lower, "crypto.") || strings.Contains(lower, ".crypto.") || strings.Contains(lower, "subtle.") || strings.HasPrefix(lower, "jsonwebtoken.") || strings.HasPrefix(lower, "jose.") {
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
	javascriptAPIs := map[string]bool{
		"generatekeypair": true, "generatekeypairsync": true, "generatesecret": true,
		"createprivatekey": true, "createpublickey": true, "createecdh": true, "diffiehellman": true,
		"createcipheriv": true, "createdecipheriv": true, "createsign": true, "createverify": true,
		"publicencrypt": true, "privatedecrypt": true, "privateencrypt": true, "publicdecrypt": true,
		"derivebits": true, "derivekey": true, "importkey": true,
		"signjwt": true, "jwtverify": true, "compactencrypt": true, "flattenedencrypt": true,
		"compactsign": true, "flattensign": true,
	}
	return javascriptAPIs[last]
}

func nativeJavaScriptExtension(extension string) bool {
	switch extension {
	case ".js", ".jsx", ".ts", ".tsx":
		return true
	default:
		return false
	}
}

func nativeCFamilyExtension(extension string) bool {
	switch extension {
	case ".c", ".cc", ".cpp", ".h", ".hpp":
		return true
	default:
		return false
	}
}

func nativeCFamilyCryptoCallee(callee string) bool {
	name := strings.TrimSpace(callee)
	for _, separator := range []string{"->", "::", "."} {
		if index := strings.LastIndex(name, separator); index >= 0 {
			name = name[index+len(separator):]
		}
	}
	for _, prefix := range []string{
		"evp_", "ssl_", "tls_", "rsa_", "ec_", "ecdsa_", "ecdh_", "dh_", "aes_", "oqs_",
		"mlkem_", "ml_kem_", "mldsa_", "ml_dsa_", "kyber_", "dilithium_", "sphincs_",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	if name == "rand" {
		return true
	}
	return false
}
