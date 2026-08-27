package classical

import (
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func TestNISTBaselineFindingAssessments(t *testing.T) {
	tests := []struct {
		name       string
		finding    model.Finding
		classical  model.Status
		compliance model.ComplianceStatus
		strength   int
	}{
		{"RSA 1024 source", finding("rsa", "RSA", "rsa.GenerateKey(rand.Reader, 1024)"), model.Red, model.ComplianceDisallowed, 0},
		{"RSA 512 source", finding("rsa", "RSA", "rsa.GenerateKey(rand.Reader, 512)"), model.Red, model.ComplianceDisallowed, 0},
		{"RSA unusual weak size", finding("rsa", "RSA", "rsa.generate_private_key(key_size=1000)"), model.Red, model.ComplianceDisallowed, 0},
		{"RSA 2048 certificate", finding("x509-public-key", "RSA", "public-key=RSA-2048"), model.Green, model.ComplianceAcceptable, 112},
		{"RSA 3072", finding("rsa", "RSA", "key_size=3072"), model.Green, model.ComplianceAcceptable, 128},
		{"RSA unknown size", finding("rsa", "RSA", "rsa.SignPSS"), model.Gray, model.ComplianceReviewRequired, 0},
		{"RSA SHA-256 is not key size", finding("rsa", "RSA", "rsa.SignData(data, HashAlgorithmName.SHA256)"), model.Gray, model.ComplianceReviewRequired, 0},
		{"P-192", finding("ecc", "ECC", "ec.generate_private_key(SECP192R1)"), model.Red, model.ComplianceDisallowed, 0},
		{"P-256", finding("ecc", "ECC", "public-key=ECDSA-P-256"), model.Green, model.ComplianceAcceptable, 128},
		{"ECC certificate signed by RSA", finding("x509-public-key", "ECC", "public-key=ECDSA-P-256 signature=SHA256-RSA"), model.Green, model.ComplianceAcceptable, 128},
		{"Ed25519 certificate", finding("x509-public-key", "Ed25519", "public-key=Ed25519"), model.Green, model.ComplianceAcceptable, 128},
		{"DH 1024", finding("diffie-hellman", "DH", "DH key_size=1024"), model.Red, model.ComplianceDisallowed, 0},
		{"DH 2048", finding("diffie-hellman", "DH", "DH key_size=2048"), model.Green, model.ComplianceAcceptable, 112},
		{"MD5", finding("md5", "MD5", "hashlib.md5"), model.Red, model.ComplianceDisallowed, 0},
		{"SHA-1 general", finding("sha1", "SHA-1", "hashlib.sha1"), model.Yellow, model.ComplianceDeprecated, 0},
		{"SHA-1 certificate signature", finding("x509-public-key", "RSA", "public-key=RSA-2048 signature=SHA1-RSA"), model.Red, model.ComplianceDisallowed, 0},
		{"DES", finding("des", "DES", "DES.new"), model.Red, model.ComplianceDisallowed, 0},
		{"Triple DES", finding("triple-des", "Triple DES", "DESede"), model.Red, model.ComplianceDisallowed, 0},
		{"RC4", finding("rc4", "RC4", "ARCFOUR"), model.Red, model.ComplianceDisallowed, 0},
		{"AES ECB", finding("aes-ecb", "AES-ECB", "AES/ECB/NoPadding"), model.Red, model.ComplianceDisallowed, 0},
		{"AES CBC", finding("aes-cbc", "AES-CBC", "AES/CBC/PKCS5Padding"), model.Yellow, model.ComplianceReviewRequired, 0},
		{"AES GCM", finding("aes-gcm", "AES-GCM", "AES/GCM/NoPadding"), model.Green, model.ComplianceAcceptable, 0},
		{"TLS 1.0", finding("tls-protocol", "TLS 1.0", "negotiated-protocol=TLS 1.0"), model.Red, model.ComplianceDisallowed, 0},
		{"TLS 1.3", finding("tls-protocol", "TLS 1.3", "negotiated-protocol=TLS 1.3"), model.Green, model.ComplianceAcceptable, 0},
		{"ML-KEM", model.Finding{RuleID: "ml-kem", Algorithm: "ML-KEM", Category: "post-quantum"}, model.Green, model.ComplianceAcceptable, 0},
		{"possible private-key container", finding("private-key-container-marker", "Potential private-key container", "container marker"), model.Gray, model.ComplianceReviewRequired, 0},
	}
	policy := NISTBaseline{}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := policy.Evaluate([]model.Finding{test.finding}, completeCoverage(), 0)
			got := result.Findings[0]
			if got.Classical == nil || got.Classical.Status != test.classical || got.Classical.StrengthBits != test.strength {
				t.Fatalf("classical assessment = %+v, want status=%s strength=%d", got.Classical, test.classical, test.strength)
			}
			if len(got.Standards) != 1 || got.Standards[0].Status != test.compliance || got.Standards[0].Profile != ProfileName || got.Standards[0].Version != ProfileVersion {
				t.Fatalf("standards assessment = %+v, want %s", got.Standards, test.compliance)
			}
			if got.Status != test.finding.Status || got.QuantumRisk != test.finding.QuantumRisk {
				t.Fatal("classical policy changed the independent PQC assessment")
			}
		})
	}
}

func TestOperationAwareLegacyAndUncertainContexts(t *testing.T) {
	tests := []struct {
		name       string
		finding    model.Finding
		operation  model.CryptoOperation
		classical  model.Status
		compliance model.ComplianceStatus
	}{
		{"SHA-1 signing", finding("sha1", "SHA-1", "signature.Sign(payload) SHA1"), model.OperationSigning, model.Red, model.ComplianceDisallowed},
		{"SHA-1 verification", finding("sha1", "SHA-1", "signature.Verify(payload) SHA1"), model.OperationVerification, model.Yellow, model.ComplianceLegacyUse},
		{"SHA-1 named checksum", finding("sha1", "SHA-1", "checksum := sha1.Sum(payload)"), model.OperationNonSecurityChecksum, model.Gray, model.ComplianceReviewRequired},
		{"MD5 named checksum", finding("md5", "MD5", "contentChecksum := md5.Sum(payload)"), model.OperationNonSecurityChecksum, model.Gray, model.ComplianceReviewRequired},
		{"RSA-1024 generation", finding("rsa", "RSA", "rsa.GenerateKey(reader, 1024)"), model.OperationKeyGeneration, model.Red, model.ComplianceDisallowed},
		{"RSA-1024 verification", finding("rsa", "RSA", "rsa.VerifyPKCS1v15 key_size=1024"), model.OperationVerification, model.Yellow, model.ComplianceLegacyUse},
		{"TDEA encryption", finding("triple-des", "Triple DES", "cipher.Encrypt(payload)"), model.OperationEncryption, model.Red, model.ComplianceDisallowed},
		{"TDEA legacy decryption", finding("triple-des", "Triple DES", "legacyCipher.Decrypt(archive)"), model.OperationLegacyRead, model.Yellow, model.ComplianceLegacyUse},
		{"PBKDF2 below floor", finding("pbkdf2", "PBKDF2", "pbkdf2.Key(password, salt, 999, 32, sha256.New)"), model.OperationKeyDerivation, model.Red, model.ComplianceDisallowed},
		{"PBKDF2 review", finding("pbkdf2", "PBKDF2", "pbkdf2.Key(password, salt, 100000, 32, sha256.New)"), model.OperationKeyDerivation, model.Yellow, model.ComplianceReviewRequired},
		{"PBKDF2 unknown", finding("pbkdf2", "PBKDF2", "pbkdf2.Key(password, salt, configuredIterations, 32, sha256.New)"), model.OperationKeyDerivation, model.Gray, model.ComplianceReviewRequired},
		{"insecure RNG", finding("insecure-rng", "General-purpose PRNG", "token := math/rand.Int63()"), model.OperationRandomGeneration, model.Red, model.ComplianceDisallowed},
		{"static nonce", finding("static-nonce", "Static nonce/IV", "nonce := make([]byte, 12)"), model.OperationNonceGeneration, model.Red, model.ComplianceDisallowed},
		{"HMAC incomplete parameters", finding("hmac", "HMAC", "hmac.New(sha256.New, key)"), model.OperationMessageAuthentication, model.Gray, model.ComplianceReviewRequired},
		{"short GCM tag", finding("aes-gcm", "AES-GCM", "cipher.NewGCMWithTagSize(block, 8)"), model.OperationEncryption, model.Red, model.ComplianceDisallowed},
		{"current GCM tag", finding("aes-gcm", "AES-GCM", "cipher.NewGCMWithTagSize(block, 16)"), model.OperationEncryption, model.Green, model.ComplianceAcceptable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := (NISTBaseline{}).Evaluate([]model.Finding{test.finding}, completeCoverage(), 0)
			assessment := result.Findings[0].Classical
			if assessment == nil || assessment.Operation != test.operation || assessment.Status != test.classical {
				t.Fatalf("assessment=%+v, want operation=%s status=%s", assessment, test.operation, test.classical)
			}
			if result.Findings[0].Standards[0].Status != test.compliance {
				t.Fatalf("standard=%+v, want %s", result.Findings[0].Standards[0], test.compliance)
			}
		})
	}
}

func TestTypedCryptographicParametersAreProducedWithoutRawFactForwarding(t *testing.T) {
	tests := []struct {
		finding model.Finding
		check   func(*model.CryptographicParameters) bool
	}{
		{finding("rsa", "RSA", "rsa.GenerateKey(rand.Reader, 3072) SHA256 RSASignaturePadding.Pss"), func(value *model.CryptographicParameters) bool {
			return value.KeySizeBits == 3072 && value.EstimatedSecurityStrengthBits == 128 && value.Digest == "SHA-256" && value.Padding == "PSS" && value.Operation == model.OperationKeyGeneration
		}},
		{finding("ecc", "ECC", "public-key=ECDSA-P-256"), func(value *model.CryptographicParameters) bool { return value.Curve == "P-256" }},
		{finding("aes-gcm", "AES-GCM", "cipher.NewGCMWithTagSize(block, 16)"), func(value *model.CryptographicParameters) bool {
			return value.CipherMode == "GCM" && value.AuthenticationTagBits == 128
		}},
		{finding("pbkdf2", "PBKDF2", "pbkdf2.Key(password, salt, 100000, 32, sha256.New)"), func(value *model.CryptographicParameters) bool {
			return value.PBKDF2Iterations == 100000 && value.Digest == "SHA-256"
		}},
		{model.Finding{RuleID: "tls-protocol", Algorithm: "TLS 1.3", SemanticFacts: []string{"negotiated-protocol=TLS 1.3"}, Status: model.Green}, func(value *model.CryptographicParameters) bool {
			return value.ProtocolVersion == "TLS 1.3" && value.Operation == model.OperationTransportProtection
		}},
		{model.Finding{RuleID: "tls-key-exchange", Algorithm: "X25519MLKEM768", SemanticFacts: []string{"negotiated-group=X25519MLKEM768"}, Status: model.Green}, func(value *model.CryptographicParameters) bool {
			return value.KeyEstablishmentGroup == "X25519MLKEM768" && value.Operation == model.OperationKeyEstablishment
		}},
		{finding("diffie-hellman", "Finite-field Diffie-Hellman", "wrapper(P-256)"), func(value *model.CryptographicParameters) bool { return value.Curve == "" }},
		{finding("ml-kem", "ML-KEM", "hybrid(X25519, ML-KEM)"), func(value *model.CryptographicParameters) bool { return value.Curve == "" }},
	}
	for _, test := range tests {
		result := (NISTBaseline{}).Evaluate([]model.Finding{test.finding}, completeCoverage(), 0)
		parameters := result.Findings[0].Parameters
		if parameters == nil || parameters.Validate() != nil || !test.check(parameters) {
			t.Fatalf("parameters=%+v finding=%+v", parameters, test.finding)
		}
	}
}

func TestCertificateLifecycleUsesInjectedEvaluationTime(t *testing.T) {
	evaluationTime := time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	base := model.Finding{
		RuleID: "x509-public-key", Algorithm: "RSA", Use: "identity/signature", Status: model.Red, QuantumRisk: true,
		SemanticFacts: []string{"public-key=RSA-2048", "not-before=2025-01-01T00:00:00Z", "not-after=2026-01-01T00:00:00Z", "key-usage=digital-signature"},
	}
	result := (NISTBaseline{}).EvaluateAt([]model.Finding{base}, completeCoverage(), 0, EvaluationContext{At: evaluationTime})
	if assessment := result.Findings[0].Classical; assessment == nil || assessment.Status != model.Red || assessment.Operation != model.OperationCertificateValidation || !strings.Contains(assessment.Reason, "expired") {
		t.Fatalf("expired certificate assessment=%+v", assessment)
	}
	base.SemanticFacts[2] = "not-after=2027-01-01T00:00:00Z"
	result = (NISTBaseline{}).EvaluateAt([]model.Finding{base}, completeCoverage(), 0, EvaluationContext{At: evaluationTime})
	if assessment := result.Findings[0].Classical; assessment == nil || assessment.Status != model.Green {
		t.Fatalf("valid certificate assessment=%+v", assessment)
	}
}

func TestNISTBaselineAggregatePrecedenceAndCoverage(t *testing.T) {
	policy := NISTBaseline{}
	red := finding("md5", "MD5", "hashlib.md5")
	yellow := finding("sha1", "SHA-1", "hashlib.sha1")
	green := finding("aes-gcm", "AES-GCM", "AES/GCM/NoPadding")

	result := policy.Evaluate([]model.Finding{green}, completeCoverage(), 0)
	if result.Classical.Status != model.Green || result.Standards.Status != model.Green {
		t.Fatalf("acceptable complete inventory was not green: %+v", result)
	}
	result = policy.Evaluate([]model.Finding{green}, model.Coverage{FilesScanned: 1, FilesUnsupported: 1}, 0)
	if result.Classical.Status != model.Gray || result.Standards.Status != model.Gray {
		t.Fatalf("incomplete coverage did not force gray: %+v", result)
	}
	result = policy.Evaluate([]model.Finding{yellow, green}, completeCoverage(), 0)
	if result.Classical.Status != model.Yellow || result.Standards.Status != model.Yellow {
		t.Fatalf("deprecated observation did not take precedence: %+v", result)
	}
	result = policy.Evaluate([]model.Finding{red, yellow, green}, completeCoverage(), 0)
	if result.Classical.Status != model.Red || result.Standards.Status != model.Red {
		t.Fatalf("disallowed observation did not take precedence: %+v", result)
	}
	red.Suppressed = true
	result = policy.Evaluate([]model.Finding{red, green}, completeCoverage(), 0)
	if result.Classical.Status != model.Green || result.Classical.Summary[model.Red] != 0 {
		t.Fatalf("suppressed observation affected posture: %+v", result)
	}
	if result.Findings[0].Classical == nil {
		t.Fatal("suppressed finding lost its audit annotation")
	}
}

func TestNISTBaselineNoFindingsAndErrorsAreGray(t *testing.T) {
	for _, test := range []struct {
		findings []model.Finding
		errors   int
	}{{nil, 0}, {[]model.Finding{finding("aes-gcm", "AES-GCM", "AES/GCM")}, 1}} {
		result := (NISTBaseline{}).Evaluate(test.findings, completeCoverage(), test.errors)
		if result.Classical.Status != model.Gray || result.Standards.Status != model.Gray || !strings.Contains(result.Classical.Conclusion, "incomplete") {
			t.Fatalf("unknown posture did not fail closed: %+v", result)
		}
	}
}

func finding(ruleID, algorithm, fact string) model.Finding {
	return model.Finding{RuleID: ruleID, Algorithm: algorithm, SemanticFacts: []string{fact}, Status: model.Green}
}

func completeCoverage() model.Coverage { return model.Coverage{FilesScanned: 1} }

func FuzzTypedCryptographicParameterExtraction(f *testing.F) {
	f.Add("rsa", "RSA", "rsa.GenerateKey(rand.Reader, 3072)")
	f.Add("tls-protocol", "TLS 1.3", "negotiated-protocol=TLS 1.3")
	f.Add("ecc", "ECC", "public-key=ECDSA-P-256")
	f.Fuzz(func(t *testing.T, ruleID, algorithm, fact string) {
		if len(ruleID) > 128 || len(algorithm) > 128 || len(fact) > 2048 {
			return
		}
		result := (NISTBaseline{}).Evaluate([]model.Finding{{RuleID: ruleID, Algorithm: algorithm, SemanticFacts: []string{fact}, Status: model.Gray}}, completeCoverage(), 0)
		if len(result.Findings) != 1 {
			t.Fatal("typed parameter evaluation changed finding cardinality")
		}
		if parameters := result.Findings[0].Parameters; parameters != nil && parameters.Validate() != nil {
			t.Fatalf("extractor produced invalid parameters: %+v", parameters)
		}
	})
}
