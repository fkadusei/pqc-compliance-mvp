//go:build cgo

package detector

import (
	"regexp"
	"sort"
	"strings"

	tree_sitter "github.com/tree-sitter/go-tree-sitter"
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
	lines    []string
	facts    map[int][]string
	detector string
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
	aliases := map[string]string{}
	if extension == ".java" {
		aliases = javaAliases(string(aliasSource))
	} else {
		aliases = javaScriptAliases(string(aliasSource))
	}

	facts := map[int][]string{}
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
		for i := node.ChildCount(); i > 0; i-- {
			if child := node.Child(i - 1); child != nil {
				stack = append(stack, child)
			}
		}
	}

	return &nativeCStyleAnalyzer{
		lines:    strings.Split(string(filtered), "\n"),
		facts:    facts,
		detector: detectorName,
	}, true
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
		if nativeStringNode(extension, current.Kind()) {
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

func safeCryptoLiteral(raw string) bool {
	value := strings.TrimSpace(raw)
	value = strings.Trim(value, "'\"`")
	if value == "" || len(value) > 96 {
		return false
	}
	return safeCryptoLiteralPattern.MatchString(value)
}

var safeCryptoLiteralPattern = regexp.MustCompile(`(?i)^(?:rsa|ec|dh|ecdh|ecdsa|x25519|ed25519|p-(?:256|384|521)|prime256v1|secp[0-9a-z]+|nistp\d+|aes(?:-\d+)?-gcm|aes/gcm/nopadding|chacha20-poly1305|sha-?\d+|hmacsha\d+|sha\d+withrsa|rsa/ecb/oaepwithsha-\d+andmgf1padding|rsa-(?:oaep|pss)|ecdhe-(?:rsa|ecdsa)|ml[-_]?(?:kem|dsa)(?:[-_]?\d+)?|x25519mlkem\d+|kyber\d*|dilithium\d*|sphincs[0-9a-z_+.-]*|rs(?:256|384|512)|es(?:256|384|512)|eddsa|pkcs\d+)$`)

func nativeLanguage(extension string) (*tree_sitter.Language, string, bool) {
	switch extension {
	case ".java":
		return tree_sitter.NewLanguage(tree_sitter_java.Language()), "java-tree-sitter-v1", true
	case ".js", ".jsx":
		return tree_sitter.NewLanguage(tree_sitter_javascript.Language()), "javascript-tree-sitter-v1", true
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
	return Line{
		Number:     number,
		Raw:        raw,
		Searchable: searchable,
		Kind:       "code",
		Confidence: "HIGH",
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
	if extension == ".java" {
		return kind == "string_literal" || kind == "character_literal"
	}
	return kind == "string" || kind == "string_fragment" || kind == "regex"
}

func blankNativeNode(output []byte, node *tree_sitter.Node) {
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
	if extension == ".java" {
		return kind == "method_invocation" || kind == "object_creation_expression"
	}
	return kind == "call_expression" || kind == "new_expression"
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
	lower := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(callee, "new ")))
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
		javaAPIs := []string{
			"keypairgenerator.", "keyagreement.", "cipher.", "signature.", "messagedigest.",
			"mac.", "keyfactory.", "secretkeyfactory.", "algorithmparameters.", "keystore.",
			"securerandom.", "rsakey", "eckey", "ecdh", "ecdsa", "aesgcm", "aead",
		}
		for _, api := range javaAPIs {
			if strings.Contains(lower, api) {
				return true
			}
		}
		return false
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
