package classical

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

type operationContext struct {
	Operation  model.CryptoOperation
	Confidence string
}

func inferOperation(finding model.Finding) operationContext {
	if cryptodb.IsGoResticSourceRule(finding.RuleID) {
		p := goResticSourceContext(finding)
		if p.Valid {
			return operationContext{p.Operation, p.Confidence}
		}
		return operationContext{model.OperationUnknown, "LOW"}
	}
	if finding.RuleID == cryptodb.OpenSSLRSASourceRule {
		return openSSLRSASourceOperation(opensslRSASourceContext(finding))
	}
	if finding.RuleID == cryptodb.JavaScriptWebCryptoRule {
		return webCryptoSourceOperation(javascriptWebCryptoContext(finding))
	}
	if finding.RuleID == cryptodb.JavaScriptJWTRule {
		return jwtSourceOperation(javascriptJWTContext(finding))
	}
	if finding.RuleID == "go-rsa-signature" {
		p := goRSASignatureContext(finding)
		if !p.Valid || p.Role == "unresolved" {
			return operationContext{model.OperationUnknown, "LOW"}
		}
		if p.Role == "verification" {
			return operationContext{model.OperationVerification, "HIGH"}
		}
		return operationContext{model.OperationSigning, "HIGH"}
	}
	if (finding.Detector == "csharp-tree-sitter-v9" || finding.Detector == "csharp-lexical-v9") && (finding.RuleID == "hmac" || finding.RuleID == "csharp-crypto-rng") {
		if finding.Use == "conditional-source-observation" {
			return operationContext{model.OperationUnknown, "LOW"}
		}
		if finding.Use == "field-source-observation" {
			if finding.RuleID == "hmac" {
				return operationContext{model.OperationMessageAuthentication, "MEDIUM"}
			}
			return operationContext{model.OperationRandomGeneration, "MEDIUM"}
		}
	}
	if p, ok := csharpPrunedRSAOperation(finding); ok {
		return operationContext{p.Operation, p.OperationConfidence}
	}
	if csharpConstructionObservation(finding) {
		if finding.Use == "key-generation-request" && finding.RuleID == "rsa" {
			return operationContext{model.OperationKeyGeneration, "HIGH"}
		}
		return operationContext{model.OperationUnknown, "LOW"}
	}
	combined := findingText(finding)
	switch finding.RuleID {
	case cryptodb.GoCTRSourceRule:
		return operationContext{model.OperationUnknown, "LOW"}
	case cryptodb.GoRandomReadRule:
		return operationContext{model.OperationRandomGeneration, "HIGH"}
	case cryptodb.GoConstantTimeCompareRule:
		return operationContext{model.OperationUnknown, "LOW"}
	case "csharp-static-mac", "csharp-static-hash":
		if finding.Use == "unresolved-operation-observation" {
			return operationContext{model.OperationUnknown, "LOW"}
		}
		if finding.RuleID == "csharp-static-mac" {
			return operationContext{model.OperationMessageAuthentication, "HIGH"}
		}
		return operationContext{model.OperationHashing, "HIGH"}
	case "java-hash-factory", "java-secret-key-factory", "java-mac-factory", "java-key-generator-factory", "csharp-unresolved-hmac-call", "csharp-hash-factory":
		return operationContext{model.OperationUnknown, "LOW"}
	case "csharp-crypto-rng":
		if finding.Use == "factory-observation" || finding.Use == "unresolved-operation-observation" {
			return operationContext{model.OperationUnknown, "LOW"}
		}
		return operationContext{model.OperationRandomGeneration, "HIGH"}
	case "x509-public-key", "tls-peer-certificate":
		return operationContext{model.OperationCertificateValidation, "HIGH"}
	case "private-key-marker", "rsa-private-key-marker", "private-key-container-marker":
		return operationContext{model.OperationPrivateKeyStorage, "HIGH"}
	case "tls-protocol", "legacy-tls":
		return operationContext{model.OperationTransportProtection, "HIGH"}
	case "tls-key-exchange", "diffie-hellman":
		return operationContext{model.OperationKeyEstablishment, "HIGH"}
	case "csharp-pbkdf2":
		if finding.Use == "unresolved-operation-observation" {
			return operationContext{model.OperationUnknown, "LOW"}
		}
		return operationContext{model.OperationKeyDerivation, "HIGH"}
	case "pbkdf2":
		return operationContext{model.OperationKeyDerivation, "HIGH"}
	case "insecure-rng":
		return operationContext{model.OperationRandomGeneration, "HIGH"}
	case "static-nonce":
		return operationContext{model.OperationNonceGeneration, "HIGH"}
	case "hmac":
		if finding.Use == "factory-observation" {
			return operationContext{model.OperationUnknown, "LOW"}
		}
		return operationContext{model.OperationMessageAuthentication, "HIGH"}
	}

	operation := model.OperationUnknown
	confidence := "LOW"
	switch {
	case containsAny(combined, ".VERIFY", "VERIFY(", "VERIFYDATA", "VERIFYHASH", "CREATEVERIFY", "CHECKSIGNATURE", "SIGNATURE.VERIFY"):
		operation, confidence = model.OperationVerification, "HIGH"
	case containsAny(combined, ".SIGN(", "SIGNDATA", "SIGNHASH", "CREATESIGN", "SIGNATURE.SIGN", "SIGNJWT", "COMPACTSIGN"):
		operation, confidence = model.OperationSigning, "HIGH"
	case containsAny(combined, ".DECRYPT", "DECRYPT(", "DECRYPTOR", "CREATEDECIPHER", "PRIVATEDECRYPT", "AEAD.OPEN", ".OPEN("):
		operation, confidence = model.OperationDecryption, "HIGH"
	case containsAny(combined, ".ENCRYPT", "ENCRYPT(", "ENCRYPTOR", "CREATECIPHER", "PUBLICENCRYPT", "AEAD.SEAL", ".SEAL("):
		operation, confidence = model.OperationEncryption, "HIGH"
	case containsAny(combined, "GENERATEKEY", "GENERATE_PRIVATE_KEY", "GENERATEPRIVATEKEY", "KEYPAIRGENERATOR", "RSA_GENERATE_KEY"):
		operation, confidence = model.OperationKeyGeneration, "HIGH"
	case containsAny(combined, "HMAC", "CREATEHMAC", "MAC.GETINSTANCE"):
		operation, confidence = model.OperationMessageAuthentication, "HIGH"
	case containsAny(combined, "PBKDF", "RFC2898DERIVEBYTES", "PBEKEYSPEC"):
		operation, confidence = model.OperationKeyDerivation, "HIGH"
	case finding.RuleID == "md5" || finding.RuleID == "sha1":
		if containsAny(combined, "CHECKSUM", "ETAG", "CACHE_KEY", "CACHE KEY", "CONTENT HASH", "DEDUP") {
			operation, confidence = model.OperationNonSecurityChecksum, "MEDIUM"
		} else {
			operation, confidence = model.OperationHashing, "MEDIUM"
		}
	case strings.Contains(strings.ToUpper(finding.Use), "KEY-ESTABLISHMENT"):
		operation, confidence = model.OperationKeyEstablishment, "MEDIUM"
	case strings.Contains(strings.ToUpper(finding.Use), "ENCRYPTION"):
		operation, confidence = model.OperationEncryption, "MEDIUM"
	case finding.RuleID == "aes-gcm" || finding.RuleID == "aes-cbc" || finding.RuleID == "aes-ecb" || finding.RuleID == "des" || finding.RuleID == "triple-des" || finding.RuleID == "rc4":
		operation, confidence = model.OperationEncryption, "MEDIUM"
	case strings.Contains(strings.ToUpper(finding.Use), "SIGNATURE"):
		operation, confidence = model.OperationUnknown, "LOW"
	}
	if (operation == model.OperationVerification || operation == model.OperationDecryption) && containsAny(combined, "LEGACY", "ARCHIVE", "MIGRAT", "BACKWARD", "READ-ONLY", "READ_ONLY", "COMPAT") {
		return operationContext{model.OperationLegacyRead, confidence}
	}
	return operationContext{operation, confidence}
}

func csharpConstructionObservation(f model.Finding) bool {
	if f.Detector != "csharp-tree-sitter-v9" && f.Detector != "csharp-lexical-v9" && f.Detector != "csharp-tree-sitter-v8" && f.Detector != "csharp-lexical-v8" && f.Detector != "csharp-tree-sitter-v7" && f.Detector != "csharp-lexical-v7" && f.Detector != "csharp-tree-sitter-v6" && f.Detector != "csharp-lexical-v6" {
		return false
	}
	if f.Use != "factory-observation" && f.Use != "invalid-factory-observation" && f.Use != "unresolved-operation-observation" && f.Use != "key-generation-request" {
		return false
	}
	return f.RuleID == "rsa" || f.RuleID == "aes-block" || f.RuleID == "aes-gcm" || f.RuleID == "pbkdf2"
}

func findingText(finding model.Finding) string {
	algorithm := finding.Algorithm
	// The catalog's broad family label lists possible algorithms, not an
	// observed curve. Actual X25519/curve evidence must come from the source.
	if finding.RuleID == "ecc" && strings.EqualFold(algorithm, "ECC/ECDSA/ECDH/X25519") {
		algorithm = "ECC"
	}
	parts := []string{finding.RuleID, algorithm, finding.Use, finding.Evidence}
	if digest := csharpPrunedHMACFactoryDigest(finding); digest != "" {
		parts = append(parts, digest)
	}
	if p, ok := csharpPrunedRSAOperation(finding); ok {
		if p.KeySizeBits > 0 {
			parts = append(parts, "key_size="+strconv.Itoa(p.KeySizeBits))
		}
		parts = append(parts, p.Digest)
	}
	parts = append(parts, finding.SemanticFacts...)
	return strings.ToUpper(strings.Join(parts, " "))
}

func containsAny(value string, markers ...string) bool {
	for _, marker := range markers {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

var pbkdfIterationPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:iterations?|rounds?|iteration_count)\s*[=:]\s*([0-9]{1,10})\b`),
	regexp.MustCompile(`(?i)\bPBEKeySpec\s*\(\s*[^,]{1,128},\s*[^,]{1,128},\s*([0-9]{1,10})\s*,`),
	regexp.MustCompile(`(?i)\bRfc2898DeriveBytes\s*\(\s*[^,]{1,128},\s*[^,]{1,128},\s*([0-9]{1,10})(?:\s*,|\s*\))`),
	regexp.MustCompile(`(?i)\bpbkdf2\.Key\s*\(\s*[^,]{1,128},\s*[^,]{1,128},\s*([0-9]{1,10})\s*,`),
	regexp.MustCompile(`(?i)\bpbkdf2_hmac\s*\(\s*[^,]{1,128},\s*[^,]{1,128},\s*[^,]{1,128},\s*([0-9]{1,10})(?:\s*,|\s*\))`),
}

func pbkdfIterations(value string) (int, bool) {
	for _, pattern := range pbkdfIterationPatterns {
		if number, ok := capturedInt(pattern, value); ok {
			return number, true
		}
	}
	return 0, false
}

var (
	gcmTagBitsPattern  = regexp.MustCompile(`(?i)\bGCMParameterSpec\s*\(\s*([0-9]{1,4})\s*,`)
	gcmTagBytesPattern = regexp.MustCompile(`(?i)\bNewGCMWithTagSize\s*\([^)]{0,128},\s*([0-9]{1,3})\s*\)`)
)

func gcmTagBits(value string) (int, bool) {
	if bits, ok := capturedInt(gcmTagBitsPattern, value); ok {
		return bits, true
	}
	if bytes, ok := capturedInt(gcmTagBytesPattern, value); ok {
		return bytes * 8, true
	}
	return 0, false
}

func capturedInt(pattern *regexp.Regexp, value string) (int, bool) {
	match := pattern.FindStringSubmatch(value)
	if len(match) != 2 {
		return 0, false
	}
	number, err := strconv.Atoi(match[1])
	return number, err == nil
}

func semanticTime(finding model.Finding, prefix string) (time.Time, bool) {
	for _, fact := range finding.SemanticFacts {
		if !strings.HasPrefix(fact, prefix) {
			continue
		}
		value, err := time.Parse(time.RFC3339, strings.TrimPrefix(fact, prefix))
		return value, err == nil
	}
	return time.Time{}, false
}

func semanticValue(finding model.Finding, prefix string) (string, bool) {
	for _, fact := range finding.SemanticFacts {
		if strings.HasPrefix(fact, prefix) {
			return strings.TrimPrefix(fact, prefix), true
		}
	}
	return "", false
}
