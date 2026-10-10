// Package classical evaluates already-collected cryptographic observations
// under a versioned classical-security and standards profile. It does not scan
// targets and cannot alter PQC readiness.
package classical

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

const (
	ProfileName    = "NIST"
	ProfileVersion = "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.22.0"
)

type Result struct {
	Findings  []model.Finding
	Classical model.ClassicalPosture
	Standards model.StandardsPosture
}

type Policy interface {
	Evaluate([]model.Finding, model.Coverage, int) Result
}

// ContextualPolicy receives the report evaluation time without breaking
// existing injected Policy implementations. Time-sensitive rules are skipped
// when callers use the legacy Evaluate method directly.
type ContextualPolicy interface {
	Policy
	EvaluateAt([]model.Finding, model.Coverage, int, EvaluationContext) Result
}

type EvaluationContext struct {
	At time.Time
}

type NISTBaseline struct{}

func (NISTBaseline) Evaluate(findings []model.Finding, coverage model.Coverage, scanErrors int) Result {
	return (NISTBaseline{}).EvaluateAt(findings, coverage, scanErrors, EvaluationContext{})
}

func (NISTBaseline) EvaluateAt(findings []model.Finding, coverage model.Coverage, scanErrors int, context EvaluationContext) Result {
	annotated := append([]model.Finding(nil), findings...)
	classicalSummary := newClassicalSummary()
	standardsSummary := newStandardsSummary()
	active := 0
	for index := range annotated {
		assessment, standard := assess(annotated[index], context)
		finding := annotated[index]
		if (finding.Detector == "csharp-tree-sitter-v9" || finding.Detector == "csharp-lexical-v9") && (finding.RuleID == "hmac" || finding.RuleID == "csharp-crypto-rng") {
			prefix := ""
			if finding.Use == "conditional-source-observation" {
				prefix = "A null-conditional source call is observed; non-null state and runtime execution are not established. "
			}
			if finding.Use == "field-source-observation" {
				prefix = "A same-class declared field receiver is observed; mutable object state, runtime execution and cryptographic implementation are not established. "
			}
			assessment.Reason = prefix + assessment.Reason
			standard.Reason = prefix + standard.Reason
		}
		annotated[index].Classical = &assessment
		annotated[index].Standards = []model.StandardAssessment{standard}
		annotated[index].Parameters = extractCryptographicParameters(annotated[index], assessment)
		if annotated[index].Suppressed {
			continue
		}
		active++
		classicalSummary[assessment.Status]++
		standardsSummary[standard.Status]++
	}
	classicalStatus := aggregateClassical(classicalSummary, active, coverage, scanErrors)
	standardsStatus := aggregateStandards(standardsSummary, active, coverage, scanErrors)
	return Result{Findings: annotated,
		Classical: model.ClassicalPosture{Status: classicalStatus, Summary: classicalSummary, Conclusion: classicalConclusion(classicalStatus)},
		Standards: model.StandardsPosture{Profile: ProfileName, Version: ProfileVersion, Status: standardsStatus, Summary: standardsSummary, Conclusion: standardsConclusion(standardsStatus)},
	}
}

func extractCryptographicParameters(finding model.Finding, assessment model.ClassicalAssessment) *model.CryptographicParameters {
	combined := findingText(finding)
	parameters := model.CryptographicParameters{Operation: assessment.Operation, OperationConfidence: assessment.OperationConfidence,
		EstimatedSecurityStrengthBits: assessment.StrengthBits}
	if cryptodb.IsGoResticSourceRule(finding.RuleID) {
		p := goResticSourceContext(finding)
		if p.Valid {
			parameters.Digest = p.Digest
		}
		return &parameters // No key, cost, signature, purpose or runtime strength inference.
	}
	if finding.RuleID == cryptodb.OpenSSLRSASourceRule {
		return &parameters // Construction and requests never establish actual key size or strength.
	}
	if finding.RuleID == cryptodb.JavaScriptWebCryptoRule {
		p := javascriptWebCryptoContext(finding)
		parameters.Digest, parameters.Padding = p.Digest, p.Padding
		return &parameters // A source request never establishes actual key size or strength.
	}
	if finding.RuleID == cryptodb.JavaScriptJWTRule {
		p := javascriptJWTContext(finding)
		parameters.Digest, parameters.Padding = p.Digest, p.Padding
		return &parameters
	}
	if finding.RuleID == "java-hash-factory" || finding.RuleID == "java-secret-key-factory" {
		parameters.Digest = javaJCAContext(finding).Digest
		return &parameters
	}
	if finding.RuleID == "go-rsa-signature" {
		p := goRSASignatureContext(finding)
		if p.Valid {
			parameters.Padding, parameters.Digest = p.Padding, p.Digest
		}
		return &parameters
	}
	if finding.RuleID == cryptodb.GoRandomReadRule || finding.RuleID == cryptodb.GoConstantTimeCompareRule || finding.RuleID == cryptodb.GoCTRSourceRule {
		return &parameters // No buffer, key, entropy, implementation or strength inference.
	}
	if finding.RuleID == "csharp-static-mac" || finding.RuleID == "csharp-static-hash" {
		parameters.Digest = csharpStaticDigest(finding)
		return &parameters // No key/tag length or strength inferred from API/buffer size.
	}
	if p, ok := csharpPrunedRSAOperation(finding); ok {
		p.EstimatedSecurityStrengthBits = assessment.StrengthBits
		return &p
	}
	if csharpConstructionObservation(finding) {
		cfg := csharpConstructionConfiguration(finding)
		parameters.KeySizeBits, parameters.AuthenticationTagBits, parameters.PBKDF2Iterations, parameters.Digest = cfg.KeyBits, cfg.TagBits, cfg.Iterations, cfg.Digest
		if finding.RuleID == "aes-gcm" && cfg.Owned {
			parameters.CipherMode = "GCM"
		}
		return &parameters // Source configuration only; never actual key/entropy strength.
	}
	if finding.RuleID == "java-key-generator-factory" {
		_, parameters.KeySizeBits = cryptodb.JavaFactoryConfiguration(finding.SemanticFacts)
		parameters.Digest = canonicalDigest(strings.ToUpper(finding.Algorithm), finding.RuleID)
		return &parameters // Requested configuration, never estimated strength or actual key proof.
	}
	if finding.RuleID == "csharp-hash-factory" {
		parameters.Digest = cryptodb.CSharpHashFactoryDigest(finding.SemanticFacts)
		if len(finding.SemanticFacts) == 0 {
			parameters.Digest = cryptodb.CSharpHashFactoryLabelDigest(finding.Algorithm)
		}
		return &parameters
	}
	if finding.RuleID == "csharp-crypto-rng" {
		return &parameters
	} // Buffer sizes are not entropy/key strength.
	if finding.RuleID == "csharp-pbkdf2" {
		parameters.PBKDF2Iterations, parameters.Digest, _, _ = cryptodb.CSharpPBKDF2Parameters(finding.SemanticFacts)
		if len(finding.SemanticFacts) == 0 && finding.Parameters != nil {
			if finding.Parameters.Validate() == nil {
				parameters.PBKDF2Iterations = finding.Parameters.PBKDF2Iterations
				parameters.Digest = finding.Parameters.Digest
			}
		}
		return &parameters // Requested output bytes never establish strength.
	}
	if finding.RuleID == "hmac" && finding.Use == "factory-observation" && len(finding.SemanticFacts) > 1 {
		return &parameters
	}
	if bits, ok := rsaBits(combined); ok && (finding.RuleID == "rsa" || strings.EqualFold(finding.Algorithm, "RSA") || strings.Contains(combined, "PUBLIC-KEY=RSA-")) {
		parameters.KeySizeBits = bits
		if parameters.EstimatedSecurityStrengthBits == 0 {
			parameters.EstimatedSecurityStrengthBits = estimatedFiniteFieldStrength(bits)
		}
	} else if bits, ok := finiteFieldBits(combined); ok && (finding.RuleID == "dsa" || finding.RuleID == "diffie-hellman" || strings.Contains(combined, "PUBLIC-KEY=DSA")) {
		parameters.KeySizeBits = bits
		if parameters.EstimatedSecurityStrengthBits == 0 {
			parameters.EstimatedSecurityStrengthBits = estimatedFiniteFieldStrength(bits)
		}
	}
	curveApplicable := finding.RuleID == "ecc" || finding.RuleID == "x509-public-key" || finding.RuleID == "tls-peer-certificate" ||
		containsAny(strings.ToUpper(finding.Algorithm), "ECC", "ECDSA", "ECDH", "X25519", "ED25519")
	if curve, ok := canonicalCurve(combined); ok && curveApplicable {
		parameters.Curve = curve
		if parameters.EstimatedSecurityStrengthBits == 0 {
			parameters.EstimatedSecurityStrengthBits = estimatedCurveStrength(curve)
		}
	}
	switch finding.RuleID {
	case "aes-gcm", "gcm-block":
		parameters.CipherMode = "GCM"
	case "aes-cbc":
		parameters.CipherMode = "CBC"
	case "aes-ecb":
		parameters.CipherMode = "ECB"
	}
	parameters.Digest = canonicalDigest(combined, finding.RuleID)
	parameters.Padding = canonicalPadding(combined)
	if value, ok := semanticValue(finding, "negotiated-protocol="); ok && safeParameterToken(value) {
		parameters.ProtocolVersion = value
	} else if value, ok := semanticValue(finding, "TLS-VERSION="); ok && safeParameterToken(value) {
		parameters.ProtocolVersion = value
	}
	if value, ok := semanticValue(finding, "negotiated-group="); ok && safeParameterToken(value) {
		parameters.KeyEstablishmentGroup = value
	}
	if value, ok := semanticValue(finding, "signature="); ok && safeParameterToken(value) {
		parameters.SignatureAlgorithm = value
	} else if value, ok := semanticValue(finding, "SIGNATURE="); ok && safeParameterToken(value) {
		parameters.SignatureAlgorithm = value
	}
	if value, ok := semanticValue(finding, "KEY_SIZE="); ok {
		if bits, err := strconv.Atoi(value); err == nil && bits > 0 && bits <= 65536 {
			if parameters.KeySizeBits == 0 {
				parameters.KeySizeBits = bits
			}
		} else if safeParameterToken(value) {
			parameters.ParameterSet = value
		}
	}
	if iterations, ok := pbkdfIterations(combined); ok && iterations > 0 && iterations <= 1_000_000_000 {
		parameters.PBKDF2Iterations = iterations
	}
	if bits, ok := gcmTagBits(combined); ok && bits > 0 && bits <= 1024 {
		parameters.AuthenticationTagBits = bits
	}
	if err := parameters.Validate(); err != nil {
		return nil
	}
	return &parameters
}

func estimatedFiniteFieldStrength(bits int) int {
	switch {
	case bits >= 15360:
		return 256
	case bits >= 7680:
		return 192
	case bits >= 3072:
		return 128
	case bits >= 2048:
		return 112
	case bits >= 1024:
		return 80
	case bits >= 512:
		return 56
	default:
		return 0
	}
}

func estimatedCurveStrength(curve string) int {
	switch curve {
	case "P-192":
		return 96
	case "P-224":
		return 112
	case "P-256", "X25519", "Ed25519":
		return 128
	case "P-384":
		return 192
	case "P-521":
		return 256
	default:
		return 0
	}
}

var safeParameterTokenPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+:/#()\-]{0,127}$`)

func safeParameterToken(value string) bool { return safeParameterTokenPattern.MatchString(value) }

func canonicalCurve(value string) (string, bool) {
	for _, candidate := range []struct {
		name    string
		markers []string
	}{
		{"X25519", []string{"X25519"}}, {"Ed25519", []string{"ED25519"}},
		{"P-192", []string{"P-192", "P192", "SECP192", "PRIME192"}}, {"P-224", []string{"P-224", "P224", "SECP224"}},
		{"P-256", []string{"P-256", "P256", "SECP256", "PRIME256", "NISTP256"}}, {"P-384", []string{"P-384", "P384", "SECP384", "NISTP384"}},
		{"P-521", []string{"P-521", "P521", "SECP521", "NISTP521"}},
	} {
		if containsAny(value, candidate.markers...) {
			return candidate.name, true
		}
	}
	return "", false
}

func canonicalDigest(value, ruleID string) string {
	switch ruleID {
	case "md5":
		return "MD5"
	case "sha1":
		return "SHA-1"
	}
	for _, pair := range [][2]string{{"SHA3-256", "SHA3_256"}, {"SHA3-384", "SHA3_384"}, {"SHA3-512", "SHA3_512"}} {
		if strings.Contains(value, pair[0]) || strings.Contains(value, pair[1]) {
			return pair[0]
		}
	}
	for _, candidate := range []struct{ name, marker string }{{"SHA-512", "SHA512"}, {"SHA-512", "SHA-512"}, {"SHA-384", "SHA384"}, {"SHA-384", "SHA-384"}, {"SHA-256", "SHA256"}, {"SHA-256", "SHA-256"}, {"SHA-1", "SHA1"}, {"SHA-1", "SHA-1"}, {"MD5", "MD5"}} {
		if strings.Contains(value, candidate.marker) {
			return candidate.name
		}
	}
	return ""
}

func canonicalPadding(value string) string {
	switch {
	case containsAny(value, "RSASIGNATUREPADDING.PSS", "RSA_PKCS1_PSS_PADDING", "PSSPARAMETERSPEC"):
		return "PSS"
	case containsAny(value, "OAEPWITH", "RSAENCRYPTIONPADDING.OAEP", "RSA_PKCS1_OAEP_PADDING"):
		return "OAEP"
	case containsAny(value, "PKCS1V15", "PKCS1V1.5", "PKCS1PADDING", "RSA_PKCS1_PADDING"):
		return "PKCS1v1.5"
	default:
		return ""
	}
}

func assess(finding model.Finding, context EvaluationContext) (model.ClassicalAssessment, model.StandardAssessment) {
	reference := "NIST SP 800-131A Rev. 2"
	operation := inferOperation(finding)
	classical := model.ClassicalAssessment{Status: model.Gray, Reason: "The available evidence does not establish all classical-security parameters.", Operation: operation.Operation, OperationConfidence: operation.Confidence}
	standard := model.StandardAssessment{Profile: ProfileName, Version: ProfileVersion, Status: model.ComplianceReviewRequired, Reference: reference, Reason: classical.Reason}
	set := func(status model.Status, compliance model.ComplianceStatus, reason, ref string, strength int) {
		classical = model.ClassicalAssessment{Status: status, Reason: reason, StrengthBits: strength, Operation: operation.Operation, OperationConfidence: operation.Confidence}
		standard = model.StandardAssessment{Profile: ProfileName, Version: ProfileVersion, Status: compliance, Reference: ref, Reason: reason}
	}

	combined := findingText(finding)
	if cryptodb.IsGoResticSourceRule(finding.RuleID) {
		set(model.Gray, model.ComplianceReviewRequired,
			"A direct Go source API is inventoried; implementation, selected build, purpose, cost/key/signature properties and runtime success remain unproven.",
			"Go source API inventory; no cryptographic compliance approval", 0)
		return classical, standard
	}
	if finding.RuleID == cryptodb.OpenSSLRSASourceRule {
		p := opensslRSASourceContext(finding)
		reason := "An OpenSSL RSA source call is inventoried; build selection, actual key material, key size, provider and runtime success are not established."
		if p.Valid && p.Method == "RSA_new" {
			reason += " RSA_new allocates an empty object and is deprecated in OpenSSL 3.0; it is not key generation."
		}
		set(model.Gray, model.ComplianceReviewRequired, reason, "OpenSSL RSA source inventory; NIST SP 800-131A Rev. 2", 0)
		return classical, standard
	}
	if finding.RuleID == cryptodb.JavaScriptWebCryptoRule {
		p := javascriptWebCryptoContext(finding)
		reason := "A WebCrypto source request is inventoried; actual key material, strength, provider, selected key parameters and runtime execution are not established."
		if p.Valid && p.Digest == "SHA-1" {
			set(model.Yellow, model.ComplianceReviewRequired, reason+" The declared SHA-1 hash requires review before new protection use.", "W3C WebCrypto API; NIST SP 800-131A Rev. 2", 0)
		} else {
			set(model.Gray, model.ComplianceReviewRequired, reason, "W3C WebCrypto API; source inventory only", 0)
		}
		return classical, standard
	}
	if finding.RuleID == cryptodb.JavaScriptJWTRule {
		p := javascriptJWTContext(finding)
		if p.Valid && p.Selector == "none" {
			set(model.Red, model.ComplianceDisallowed, "The source request selects an unsecured JWS without a signature or MAC. The enforced baseline requires cryptographic integrity and explicit verification; runtime behavior remains unproven.", "IETF RFC 7515 / RFC 7518; enforced unsigned-token rejection", 0)
		} else {
			set(model.Gray, model.ComplianceReviewRequired, "A JWT/JWS source request is inventoried. Actual key strength, provider, token authenticity, verification policy and runtime success remain unproven; configured verification allowlists do not prove the selected algorithm.", "JWT/JWS source inventory; no runtime protection approval", 0)
		}
		return classical, standard
	}
	if finding.RuleID == "go-rsa-signature" {
		p := goRSASignatureContext(finding)
		reason := "An owned Go RSA signature API is inventoried; actual key size/strength, digest input, runtime success and implementation qualification are not established."
		switch {
		case !p.Valid || p.Role == "unresolved":
			set(model.Gray, model.ComplianceReviewRequired, "A Go RSA signature call shape is unresolved; no operation or key properties are approved.", reference, 0)
		case p.Raw && p.Padding == "PSS":
			set(model.Red, model.ComplianceDisallowed, reason+" PSS requires a supported hash; a raw/no-hash request is not a valid PSS profile.", reference, 0)
		case p.Digest == "MD5" || p.Digest == "MD5-SHA1":
			set(model.Red, model.ComplianceDisallowed, reason+" The declared signature hash is not accepted by the enforced profile.", reference, 0)
		case (p.Raw || p.Digest == "SHA-1") && p.Role == "signing":
			set(model.Red, model.ComplianceDisallowed, reason+" Raw/no-hash or SHA-1 signing requests are not accepted for new protection.", reference, 0)
		case p.Raw || p.Digest == "SHA-1":
			set(model.Yellow, model.ComplianceReviewRequired, reason+" Raw or SHA-1 verification requires explicit legacy/protocol review, not new-use approval.", reference, 0)
		default:
			set(model.Gray, model.ComplianceReviewRequired, reason, reference, 0)
		}
		return classical, standard
	}
	if csharpConstructionObservation(finding) {
		cfg := csharpConstructionConfiguration(finding)
		reason := "Source construction/configuration is observed; active cryptographic use, actual key properties and runtime execution are not established."
		if !cfg.Valid || !cfg.Owned {
			set(model.Gray, model.ComplianceReviewRequired, "A possible construction is inventoried without proven framework ownership or parameter evidence.", "Source construction; no algorithm approval", 0)
			return classical, standard
		}
		if cfg.Invalid {
			if finding.RuleID == "aes-gcm" {
				reference = "Microsoft AesGcm tag-size constraint / NIST SP 800-38D"
			}
			if finding.RuleID == "pbkdf2" {
				reference = "NIST SP 800-132"
			}
			set(model.Red, model.ComplianceDisallowed, "The source construction contains an invalid literal size/work-factor request; no runtime success or key strength is inferred.", reference, 0)
			return classical, standard
		}
		switch finding.RuleID {
		case "rsa":
			if cfg.KeyBits > 0 {
				reason = fmt.Sprintf("RSA source requests a %d-bit key; this is not measured key strength or successful runtime generation.", cfg.KeyBits)
				if cfg.KeyBits < 2048 {
					set(model.Red, model.ComplianceDisallowed, reason+" The request is below the enforced 2,048-bit minimum.", reference, 0)
					return classical, standard
				}
			}
		case "aes-gcm":
			reference = "NIST SP 800-38D"
			if cfg.TagBits > 0 {
				reason = fmt.Sprintf("AES-GCM construction requests a %d-bit tag; actual encryption, key strength, nonce uniqueness and tag verification remain unresolved.", cfg.TagBits)
			}
		case "pbkdf2":
			reference = "NIST SP 800-132"
			if cfg.Iterations > 0 {
				reason = fmt.Sprintf("PBKDF2 construction requests %d iterations; actual derivation, salt/PRF implementation and calibrated work factor remain unproven.", cfg.Iterations)
				if cfg.Iterations < 1000 {
					set(model.Red, model.ComplianceDisallowed, reason+" The request is below the enforced 1,000-iteration floor.", reference, 0)
				} else {
					set(model.Yellow, model.ComplianceReviewRequired, reason, reference, 0)
				}
				return classical, standard
			}
		}
		set(model.Gray, model.ComplianceReviewRequired, reason, reference, 0)
		return classical, standard
	}
	if status, compliance, reason, ref, ok := assessCertificateLifecycle(finding, context); ok {
		set(status, compliance, reason, ref, 0)
		return classical, standard
	}
	switch finding.RuleID {
	case cryptodb.GoCTRSourceRule:
		reason := "A Go CTR stream constructor is observed; block algorithm, key, IV properties, authentication and runtime use are unresolved."
		if finding.Use == "ctr-stream-transform-source" {
			reason = "A Go CTR stream constructor and immediate same-local keystream call are observed; block algorithm, key, IV properties, authentication, direction and runtime use are unresolved."
		}
		set(model.Gray, model.ComplianceReviewRequired, reason, "NIST SP 800-38A CTR mode; source inventory only", 0)
		return classical, standard
	case cryptodb.GoRandomReadRule:
		set(model.Gray, model.ComplianceReviewRequired, "A Go cryptographic random-source read is inventoried; output purpose, runtime entropy quality and actual use are not established.", "Go crypto/rand source inventory; implementation qualification required", 0)
		return classical, standard
	case cryptodb.GoConstantTimeCompareRule:
		set(model.Gray, model.ComplianceReviewRequired, "A Go constant-time comparison call is inventoried; equal-length handling, surrounding authentication logic and runtime use are not established.", "Go crypto/subtle source inventory; no authentication approval", 0)
		return classical, standard
	case "csharp-static-mac", "csharp-static-hash":
		digest := csharpStaticDigest(finding)
		reason := "A static hash/MAC API is inventoried; purpose, runtime execution and implementation qualification remain unproven."
		if finding.RuleID == "csharp-static-mac" {
			reason = "A static MAC API is inventoried; key strength, truncation/tag length, protocol use and runtime execution remain unproven."
		}
		switch {
		case digest == "MD5" || digest == "SHA-1" && finding.RuleID == "csharp-static-hash":
			set(model.Red, model.ComplianceDisallowed, reason+" The selected MD5/SHA-1 hash is not accepted for cryptographic integrity or signature use by the enforced profile.", reference, 0)
		case digest == "SHA-1":
			set(model.Yellow, model.ComplianceReviewRequired, reason+" A SHA-1 MAC requires explicit legacy-use review.", "NIST FIPS 198-1 / SP 800-107 Rev. 1", 0)
		default:
			set(model.Gray, model.ComplianceReviewRequired, reason, "FIPS 180-4 / FIPS 202 / HMAC; implementation and purpose review", 0)
		}
		return classical, standard
	case "csharp-unresolved-hmac-call":
		set(model.Gray, model.ComplianceReviewRequired, "A possible MAC source call is inventoried, but receiver identity, algorithm, key/tag properties and runtime execution remain unresolved.", "Source-call inventory; no algorithm compliance approval", 0)
		return classical, standard
	case "java-hash-factory", "java-secret-key-factory":
		p := javaJCAContext(finding)
		if p.Valid && p.Type == "SecretKeyFactory" && p.Selector == "ARCFOUR" {
			set(model.Red, model.ComplianceDisallowed, "ARCFOUR is the JCA name for RC4, an obsolete stream cipher not approved by the enforced profile. Provider implementation and runtime use remain unproven.", "NIST approved-algorithm profile / CMVP non-approved RC4", 0)
			return classical, standard
		}
		if p.Valid && p.Type == "SecretKeyFactory" && p.Selector == "PBKDF2WithHmacSHA1" {
			set(model.Yellow, model.ComplianceReviewRequired, "The PBKDF2 factory selects HMAC-SHA-1 as its PRF. Work factor, salt, output size, purpose and runtime remain unproven; explicit legacy and organization-policy review is required.", "NIST SP 800-132 / FIPS 198-1 / SP 800-107 Rev. 1", 0)
			return classical, standard
		}
		weak := p.Valid && (p.Type == "MessageDigest" && (p.Digest == "MD5" || p.Digest == "SHA-1") || p.Type == "SecretKeyFactory" && (p.Selector == "DES" || p.Selector == "DESede" || p.Selector == "PBEWithMD5AndDES" || p.Selector == "PBEWithSHA1AndDESede"))
		if weak {
			set(model.Red, model.ComplianceDisallowed, "The factory requests a weak hash or obsolete DES/TDEA selection disallowed by the enforced profile for new cryptographic protection. Provider implementation, actual purpose and execution remain unproven.", "NIST SP 800-131A Rev. 2 / NIST SHA-1 Transition (2022)", 0)
		} else {
			set(model.Gray, model.ComplianceReviewRequired, "A JCA hash or secret-key factory request is inventoried, not actual hashing or key derivation. Provider, purpose, iterations, salt, key properties and runtime execution remain unproven; a PBKDF2 HMAC PRF is not a standalone hash use.", "JCA factory inventory; no algorithm compliance approval", 0)
		}
		return classical, standard
	case "csharp-hash-factory":
		labelDigest := cryptodb.CSharpHashFactoryLabelDigest(finding.Algorithm)
		weak := labelDigest == "MD5" || labelDigest == "SHA-1" || finding.Algorithm == "Co-located weak hash factory selections"
		for _, fact := range finding.SemanticFacts {
			digest := cryptodb.CSharpHashFactoryDigest([]string{fact})
			weak = weak || digest == "MD5" || digest == "SHA-1"
		}
		if weak {
			set(model.Red, model.ComplianceDisallowed, "A hash factory selects MD5 or SHA-1, which the enforced profile does not accept for cryptographic integrity/signatures. Actual purpose and execution remain unresolved.", "NIST SP 800-131A Rev. 2 and NIST SHA-1 Transition (2022)", 0)
		} else {
			set(model.Gray, model.ComplianceReviewRequired, "A hash factory is inventoried; implemented algorithm, security purpose and actual hashing are not established.", "Hash-factory inventory; no algorithm compliance approval", 0)
		}
		return classical, standard
	case "csharp-crypto-rng":
		set(model.Gray, model.ComplianceReviewRequired, "A cryptographic RNG API is inventoried; implementation, generated entropy, output use and runtime execution are not established. Construction alone is not generation.", "NIST SP 800-90A Rev. 1 / SP 800-90C; implementation qualification required", 0)
		return classical, standard
	case "java-key-generator-factory":
		// Configured values remain distinct from actual key properties.
		weak, sensitive := false, false
		for _, fact := range finding.SemanticFacts {
			selector, _ := cryptodb.JavaFactoryConfiguration([]string{fact})
			weak = weak || selector == "DES" || selector == "DESede" || selector == "HmacMD5"
			sensitive = sensitive || selector == "HmacSHA1"
		}
		if len(finding.SemanticFacts) > 1 && weak {
			set(model.Red, model.ComplianceDisallowed, "At least one co-located key factory selects an obsolete algorithm; scalar parameters are not assigned across these calls. Runtime use remains unverified.", reference, 0)
			return classical, standard
		}
		if len(finding.SemanticFacts) > 1 && sensitive {
			set(model.Yellow, model.ComplianceReviewRequired, "Co-located factory configuration includes a legacy SHA-1 MAC; individual key properties and runtime use remain unresolved.", "NIST FIPS 198-1 and SP 800-107 Rev. 1", 0)
			return classical, standard
		}
		_, bits := cryptodb.JavaFactoryConfiguration(finding.SemanticFacts)
		reason := "A key factory configuration is observed; generated-key properties and actual cryptographic use remain unresolved."
		if bits > 0 {
			reason = fmt.Sprintf("The key factory requests %d bits; this is source configuration, not generated-key entropy or proven security strength. Actual use remains unresolved.", bits)
		}
		switch finding.Algorithm {
		case "DES (key factory)", "TDEA (key factory)", "HMAC-MD5 (key factory)":
			set(model.Red, model.ComplianceDisallowed, "The configured key factory selects an obsolete algorithm disallowed for new protection; runtime execution is not established.", reference, 0)
		case "HMAC-SHA-1 (key factory)":
			set(model.Yellow, model.ComplianceReviewRequired, "The configured key factory selects a legacy SHA-1 MAC; key properties and actual operation require review.", "NIST FIPS 198-1 and SP 800-107 Rev. 1", 0)
		default:
			set(model.Gray, model.ComplianceReviewRequired, reason, "JCA factory configuration; no algorithm compliance approval", 0)
		}
		return classical, standard
	case "java-mac-factory":
		set(model.Gray, model.ComplianceReviewRequired, "A JCA factory or availability probe is observed; algorithm selection, key properties and actual cryptographic use are unresolved.", "JCA factory inventory; no algorithm compliance claim", 0)
		return classical, standard
	case "aes-block":
		set(model.Gray, model.ComplianceReviewRequired, "AES block construction is observed, but mode, key strength and safe use are not established.", "NIST SP 800-38A", 0)
		return classical, standard
	case "gcm-block":
		if tagBits, ok := gcmTagBits(combined); ok && tagBits < 96 {
			set(model.Red, model.ComplianceDisallowed, "The observed GCM tag is shorter than the enforced 96-bit minimum; the underlying block algorithm remains unresolved.", "NIST SP 800-38D", 0)
		} else {
			set(model.Gray, model.ComplianceReviewRequired, "GCM construction is observed, but the underlying block algorithm, key strength and safe use are not established.", "NIST SP 800-38D", 0)
		}
		return classical, standard
	case "md5":
		if operation.Operation == model.OperationNonSecurityChecksum {
			set(model.Gray, model.ComplianceReviewRequired, "MD5 appears to be used as a non-security checksum, but static evidence cannot prove that no security decision depends on it.", "NIST SP 800-131A Rev. 2", 0)
			return classical, standard
		}
		set(model.Red, model.ComplianceDisallowed, disallowedReason(finding.RuleID), reference, 0)
		return classical, standard
	case "triple-des":
		if operation.Operation == model.OperationDecryption || operation.Operation == model.OperationLegacyRead {
			set(model.Yellow, model.ComplianceLegacyUse, "TDEA decryption is treated only as a bounded legacy-read operation; new encryption is disallowed and the dependency requires migration.", reference, 0)
			return classical, standard
		}
		set(model.Red, model.ComplianceDisallowed, disallowedReason(finding.RuleID), reference, 0)
		return classical, standard
	case "des", "rc4", "aes-ecb", "legacy-tls":
		set(model.Red, model.ComplianceDisallowed, disallowedReason(finding.RuleID), reference, 0)
		return classical, standard
	case "sha1":
		switch operation.Operation {
		case model.OperationSigning:
			set(model.Red, model.ComplianceDisallowed, "SHA-1 is disallowed for generating digital signatures.", reference, 0)
		case model.OperationVerification, model.OperationLegacyRead:
			set(model.Yellow, model.ComplianceLegacyUse, "SHA-1 signature verification is a legacy-use exception only; new signatures must use an approved hash and the dependency requires migration.", reference, 0)
		case model.OperationMessageAuthentication:
			set(model.Yellow, model.ComplianceReviewRequired, "A SHA-1-based MAC requires key-strength and protocol review; this is not an approval for new SHA-1 use.", reference, 0)
		case model.OperationNonSecurityChecksum:
			set(model.Gray, model.ComplianceReviewRequired, "SHA-1 appears to be used as a non-security checksum, but static evidence cannot prove that no security decision depends on it.", "NIST SHA-1 Transition (2022)", 0)
		default:
			set(model.Yellow, model.ComplianceDeprecated, "SHA-1 is deprecated for applying new cryptographic protection and requires migration.", "NIST SHA-1 Transition (2022)", 0)
		}
		return classical, standard
	case "aes-cbc":
		if operation.Operation == model.OperationLegacyRead || operation.Operation == model.OperationDecryption {
			set(model.Yellow, model.ComplianceLegacyUse, "AES-CBC decryption may be retained only for governed legacy reads; authenticate data independently and migrate stored content.", "NIST SP 800-38A", 0)
			return classical, standard
		}
		set(model.Yellow, model.ComplianceReviewRequired, "AES-CBC does not provide authentication by itself; verify an approved integrity construction and key/IV handling.", "NIST SP 800-38A", 0)
		return classical, standard
	case "pbkdf2", "csharp-pbkdf2":
		iterations, ok := pbkdfIterations(combined)
		if finding.RuleID == "csharp-pbkdf2" {
			var invalid bool
			iterations, _, invalid, _ = cryptodb.CSharpPBKDF2Parameters(finding.SemanticFacts)
			if len(finding.SemanticFacts) == 0 && finding.Parameters != nil && finding.Parameters.Validate() == nil {
				iterations = finding.Parameters.PBKDF2Iterations
			}
			if invalid || finding.Algorithm == "PBKDF2 (invalid iteration literal)" {
				set(model.Red, model.ComplianceDisallowed, "PBKDF2 has a non-positive literal iteration request; the request is invalid and cannot meet the enforced SP 800-132 floor.", "NIST SP 800-132", 0)
				return classical, standard
			}
			ok = iterations > 0
		}
		if ok {
			if iterations < 1000 {
				set(model.Red, model.ComplianceDisallowed, "PBKDF2 uses fewer than 1,000 iterations and does not meet the enforced SP 800-132 floor.", "NIST SP 800-132", 0)
			} else {
				set(model.Yellow, model.ComplianceReviewRequired, "PBKDF2 meets the enforced 1,000-iteration floor, but salt, PRF, password purpose, and an organization-calibrated current work factor still require review.", "NIST SP 800-132", 0)
			}
			return classical, standard
		}
		set(model.Gray, model.ComplianceReviewRequired, "PBKDF2 was observed without a statically established iteration count; salt, PRF, and purpose also require review.", "NIST SP 800-132", 0)
		return classical, standard
	case "insecure-rng":
		set(model.Red, model.ComplianceDisallowed, "A general-purpose pseudo-random generator is used in a security-sensitive context; use an approved cryptographic random-bit generator.", "NIST SP 800-90A Rev. 1 and SP 800-90C", 0)
		return classical, standard
	case "static-nonce":
		set(model.Red, model.ComplianceDisallowed, "A fixed or zero-filled nonce/IV is used in a cryptographic context; uniqueness or unpredictability requirements are not met.", "NIST SP 800-38D", 0)
		return classical, standard
	case "hmac":
		switch {
		case finding.Use == "factory-observation" && finding.Algorithm == "Co-located weak MAC factory selections":
			set(model.Red, model.ComplianceDisallowed, "At least one co-located MAC factory selects HMAC-MD5; scalar digest/key/tag parameters are not assigned across these calls.", reference, 0)
		case finding.Use == "factory-observation" && finding.Algorithm == "Co-located legacy MAC factory selections":
			set(model.Yellow, model.ComplianceReviewRequired, "Co-located MAC factories include SHA-1; individual digest/key/tag parameters and actual use remain unresolved.", reference, 0)
		case strings.Contains(combined, "MD5"):
			set(model.Red, model.ComplianceDisallowed, "HMAC-MD5 is not accepted by the enforced profile.", reference, 0)
		case strings.Contains(combined, "SHA1") || strings.Contains(combined, "SHA-1"):
			set(model.Yellow, model.ComplianceReviewRequired, "HMAC with SHA-1 requires key-strength and protocol review and must not be treated as approval for new SHA-1 use.", reference, 0)
		case containsAny(combined, "SHA256", "SHA-256", "SHA384", "SHA-384", "SHA512", "SHA-512"):
			set(model.Gray, model.ComplianceReviewRequired, "The HMAC hash is approved, but static evidence does not establish key strength, truncation length, or protocol use.", "NIST FIPS 198-1", 0)
		default:
			set(model.Gray, model.ComplianceReviewRequired, "The MAC algorithm or its key and tag parameters are incomplete.", "NIST FIPS 198-1 and SP 800-107 Rev. 1", 0)
		}
		if finding.Use == "factory-observation" {
			classical.Reason = "HMAC construction/factory is observed; actual message authentication is not established. " + classical.Reason
			standard.Reason = classical.Reason
		}
		return classical, standard
	case "private-key-marker", "rsa-private-key-marker":
		set(model.Red, model.ComplianceDisallowed, "Private key material stored in source is a critical classical-security exposure.", "NIST SP 800-57 Part 1 Rev. 5", 0)
		return classical, standard
	case "private-key-container-marker":
		set(model.Gray, model.ComplianceReviewRequired, "A cryptographic key container was detected, but its content was deliberately not opened or collected. Obtain authorized metadata from the owning keystore or key-management system.", "NIST SP 800-57 Part 1 Rev. 5", 0)
		return classical, standard
	}

	if strings.Contains(combined, "SIGNATURE=MD5") || strings.Contains(combined, "WITHMD5") {
		set(model.Red, model.ComplianceDisallowed, "The certificate or signature uses MD5, which is not acceptable for digital signatures.", reference, 0)
		return classical, standard
	}
	if strings.Contains(combined, "SIGNATURE=SHA1") || strings.Contains(combined, "SHA1WITH") {
		set(model.Red, model.ComplianceDisallowed, "The certificate or digital signature uses SHA-1 for signature generation.", reference, 0)
		return classical, standard
	}

	if finding.RuleID == "rsa" || strings.EqualFold(finding.Algorithm, "RSA") || strings.Contains(combined, "PUBLIC-KEY=RSA-") {
		if bits, ok := rsaBits(combined); ok {
			if bits < 2048 {
				if operation.Operation == model.OperationVerification || operation.Operation == model.OperationLegacyRead {
					set(model.Yellow, model.ComplianceLegacyUse, "RSA keys below 2048 bits are permitted only for bounded legacy signature verification; new signing and protection are disallowed.", reference, 0)
				} else {
					set(model.Red, model.ComplianceDisallowed, "RSA keys below 2048 bits are disallowed for new signature generation and do not provide the required 112-bit security strength.", reference, 0)
				}
			} else if provenance, ok := semanticValue(finding, "parameter-provenance="); ok && provenance == "single-local-wrapper-literal-v1" {
				set(model.Gray, model.ComplianceReviewRequired, "The key size is observed at one bounded local wrapper call; other call contexts are not established.", reference, 0)
			} else {
				strength := 112
				if bits >= 3072 {
					strength = 128
				}
				set(model.Green, model.ComplianceAcceptable, "The observed RSA key size meets the current NIST classical minimum; it remains quantum-vulnerable.", "NIST FIPS 186-5", strength)
			}
			return classical, standard
		}
		return classical, standard
	}
	if finding.RuleID == "dsa" || finding.RuleID == "diffie-hellman" || strings.Contains(combined, "PUBLIC-KEY=DSA") {
		if bits, ok := finiteFieldBits(combined); ok {
			if bits < 2048 {
				set(model.Red, model.ComplianceDisallowed, "Finite-field parameters below 2048 bits do not meet the current NIST classical minimum.", reference, 0)
			} else {
				set(model.Green, model.ComplianceAcceptable, "The observed finite-field parameter size meets the current 112-bit classical minimum; it remains quantum-vulnerable.", reference, 112)
			}
			return classical, standard
		}
		return classical, standard
	}
	if finding.RuleID == "ecc" || strings.Contains(combined, "ECDSA") || strings.Contains(combined, "ECDH") || strings.Contains(combined, "X25519") || strings.Contains(combined, "ED25519") {
		if bits, ok := curveStrength(combined); ok {
			if bits < 224 {
				set(model.Red, model.ComplianceDisallowed, "The observed elliptic curve is below the current NIST 112-bit classical-security minimum.", reference, 0)
			} else {
				strength := 112
				if bits >= 256 {
					strength = 128
				}
				set(model.Green, model.ComplianceAcceptable, "The observed elliptic curve meets the current classical minimum; it remains quantum-vulnerable.", reference, strength)
			}
			return classical, standard
		}
		return classical, standard
	}
	switch {
	case finding.RuleID == "aes-gcm":
		if tagBits, ok := gcmTagBits(combined); ok && tagBits < 96 {
			set(model.Red, model.ComplianceDisallowed, "The observed AES-GCM authentication tag is shorter than the enforced 96-bit minimum.", "NIST SP 800-38D", 0)
		} else {
			set(model.Gray, model.ComplianceReviewRequired, "AES-GCM was recognized, but key strength, nonce uniqueness and tag verification are not fully established by this observation.", "NIST SP 800-38D", 0)
		}
		return classical, standard
	case finding.RuleID == "tls-protocol":
		if strings.Contains(combined, "TLS 1.2") || strings.Contains(combined, "TLS 1.3") {
			set(model.Green, model.ComplianceAcceptable, "The negotiated TLS version meets the current NIST protocol baseline.", "NIST SP 800-52 Rev. 2", 0)
		} else {
			set(model.Red, model.ComplianceDisallowed, "The negotiated SSL/TLS protocol version is obsolete.", "NIST SP 800-52 Rev. 2", 0)
		}
		return classical, standard
	case finding.RuleID == "tls-key-exchange":
		if strings.Contains(combined, "UNKNOWN") {
			return classical, standard
		}
		set(model.Green, model.ComplianceAcceptable, "The negotiated key-establishment group has acceptable classical strength; classical groups remain quantum-vulnerable.", "NIST SP 800-52 Rev. 2", 0)
		return classical, standard
	case finding.Category == "post-quantum":
		set(model.Gray, model.ComplianceReviewRequired, "A post-quantum algorithm name was recognized; exact standardized construction, parameters and correct use are not established. Legacy aliases are not proof of FIPS conformance.", "NIST FIPS 203/204/205", 0)
		return classical, standard
	}
	return classical, standard
}

var (
	rsaKeyPatterns = []*regexp.Regexp{
		regexp.MustCompile(`PUBLIC-KEY=RSA-([0-9]{3,5})\b`),
		regexp.MustCompile(`(?:KEY[_ -]?SIZE|MODULUS[_ -]?LENGTH|RSA[_ -]?KEYGEN[_ -]?BITS)[=: (),]{1,16}([0-9]{3,5})\b`),
		regexp.MustCompile(`(?:RSA\.(?:GENERATE(?:KEY|PRIVATEKEY)|GENERATE_PRIVATE_KEY|CREATE)|RSA_GENERATE_KEY)[^0-9]{0,64}([0-9]{3,5})\b`),
	}
	finiteFieldPattern = regexp.MustCompile(`(?:KEY[_ -]?SIZE[=: ]+|(?:DSA|DH)[^0-9]{0,24})(1024|1536|2048|3072|4096|6144|8192)\b`)
)

func rsaBits(value string) (int, bool) {
	for index, pattern := range rsaKeyPatterns {
		// Python's first argument is a public exponent, not a key size. Only
		// explicit size evidence may establish size for this API.
		if index == 2 && strings.Contains(value, "RSA.GENERATE_PRIVATE_KEY") {
			continue
		}
		if bits, ok := matchedBits(pattern, value); ok {
			return bits, true
		}
	}
	return 0, false
}
func finiteFieldBits(value string) (int, bool) { return matchedBits(finiteFieldPattern, value) }
func matchedBits(pattern *regexp.Regexp, value string) (int, bool) {
	match := pattern.FindStringSubmatch(value)
	if len(match) != 2 {
		return 0, false
	}
	bits, err := strconv.Atoi(match[1])
	return bits, err == nil
}

func curveStrength(value string) (int, bool) {
	curves := []struct {
		markers []string
		bits    int
	}{{[]string{"P-192", "P192", "SECP192", "PRIME192"}, 192}, {[]string{"P-224", "P224", "SECP224"}, 224}, {[]string{"P-256", "P256", "SECP256", "PRIME256", "X25519", "ED25519"}, 256}, {[]string{"P-384", "P384", "SECP384"}, 384}, {[]string{"P-521", "P521", "SECP521"}, 521}}
	for _, curve := range curves {
		for _, marker := range curve.markers {
			if strings.Contains(value, marker) {
				return curve.bits, true
			}
		}
	}
	return 0, false
}

func assessCertificateLifecycle(finding model.Finding, context EvaluationContext) (model.Status, model.ComplianceStatus, string, string, bool) {
	if finding.RuleID != "x509-public-key" && finding.RuleID != "tls-peer-certificate" {
		return "", "", "", "", false
	}
	if !context.At.IsZero() {
		if notBefore, ok := semanticTime(finding, "not-before="); ok && context.At.Before(notBefore) {
			return model.Red, model.ComplianceDisallowed, "The certificate is not yet valid at the report evaluation time; it must not be treated as an active trusted credential.", "NIST SP 800-57 Part 1 Rev. 5", true
		}
		if notAfter, ok := semanticTime(finding, "not-after="); ok && !context.At.Before(notAfter) {
			return model.Red, model.ComplianceDisallowed, "The certificate is expired at the report evaluation time; active use is disallowed and inventory-only retention requires governance.", "NIST SP 800-57 Part 1 Rev. 5", true
		}
	}
	role, isTLSCertificate := semanticValue(finding, "certificate-role=")
	usage, hasUsage := semanticValue(finding, "key-usage=")
	if isTLSCertificate && role == "leaf" && hasUsage && usage != "unconstrained" && !containsAny(strings.ToUpper(usage), "DIGITAL-SIGNATURE", "KEY-ENCIPHERMENT", "KEY-AGREEMENT") {
		return model.Red, model.ComplianceDisallowed, "The TLS leaf certificate key-usage extension does not authorize digital signature, key encipherment, or key agreement.", "NIST SP 800-52 Rev. 2", true
	}
	return "", "", "", "", false
}

func disallowedReason(ruleID string) string {
	switch ruleID {
	case "md5":
		return "MD5 is not acceptable for cryptographic integrity or digital signatures."
	case "des":
		return "DES does not provide an acceptable classical security strength."
	case "triple-des":
		return "Triple DES/TDEA is retired for applying new cryptographic protection."
	case "rc4":
		return "RC4 is an obsolete stream cipher and is not approved for protection."
	case "aes-ecb":
		return "ECB reveals repeated plaintext patterns and is not acceptable for general data confidentiality."
	default:
		return "SSL and TLS versions earlier than TLS 1.2 are obsolete."
	}
}

func newClassicalSummary() map[model.Status]int {
	return map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
}
func newStandardsSummary() map[model.ComplianceStatus]int {
	return map[model.ComplianceStatus]int{model.ComplianceDisallowed: 0, model.ComplianceDeprecated: 0, model.ComplianceLegacyUse: 0, model.ComplianceAcceptable: 0, model.ComplianceReviewRequired: 0, model.ComplianceNotApplicable: 0}
}
func aggregateClassical(summary map[model.Status]int, active int, coverage model.Coverage, errors int) model.Status {
	if active == 0 {
		return model.Gray
	}
	if summary[model.Red] > 0 {
		return model.Red
	}
	if summary[model.Yellow] > 0 {
		return model.Yellow
	}
	if errors > 0 || !coverage.Complete() || summary[model.Gray] > 0 {
		return model.Gray
	}
	return model.Green
}
func aggregateStandards(summary map[model.ComplianceStatus]int, active int, coverage model.Coverage, errors int) model.Status {
	if active == 0 {
		return model.Gray
	}
	if summary[model.ComplianceDisallowed] > 0 {
		return model.Red
	}
	if summary[model.ComplianceDeprecated] > 0 || summary[model.ComplianceLegacyUse] > 0 {
		return model.Yellow
	}
	if errors > 0 || !coverage.Complete() || summary[model.ComplianceReviewRequired] > 0 {
		return model.Gray
	}
	return model.Green
}
func classicalConclusion(status model.Status) string {
	switch status {
	case model.Red:
		return "Classically weak or disallowed cryptography requires remediation."
	case model.Yellow:
		return "Deprecated or context-dependent classical cryptography requires a migration or review."
	case model.Green:
		return "Recognized cryptography meets the selected classical baseline; implementation details still require operational validation."
	default:
		return "Classical posture is incomplete because parameters, coverage, or collection results are insufficient."
	}
}
func standardsConclusion(status model.Status) string {
	switch status {
	case model.Red:
		return "At least one active observation is disallowed by the selected standards profile."
	case model.Yellow:
		return "At least one active observation is deprecated or permitted only for legacy use."
	case model.Green:
		return "Recognized observations are acceptable under the selected standards profile."
	default:
		return "Standards compliance requires additional parameters or complete collection coverage."
	}
}
