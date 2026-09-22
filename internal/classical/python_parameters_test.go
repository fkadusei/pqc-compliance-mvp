package classical

import (
	"github.com/example/pqcscan/internal/model"
	"testing"
	"time"
)

func TestPythonRSAExponentCannotBecomeKeySize(t *testing.T) {
	for _, text := range []string{"RSA.GENERATE_PRIVATE_KEY(PUBLIC_EXPONENT=65537, KEY_SIZE=BITS)", "RSA.GENERATE_PRIVATE_KEY(65537, BITS)", "RSA.GENERATE_PRIVATE_KEY(PUBLIC_EXPONENT=257, KEY_SIZE=BITS)"} {
		if _, ok := rsaBits(text); ok {
			t.Fatal("public exponent became key size")
		}
		assessment, _ := assess(model.Finding{RuleID: "rsa", Algorithm: "RSA", Evidence: text}, EvaluationContext{At: time.Now()})
		if assessment.Status != model.Gray || assessment.StrengthBits != 0 {
			t.Fatal("unknown size gained assurance")
		}
	}
	if bits, ok := rsaBits("RSA.GENERATE_PRIVATE_KEY(PUBLIC_EXPONENT=65537,KEY_SIZE=2048)"); !ok || bits != 2048 {
		t.Fatal("explicit Python size lost")
	}
}

func TestECCFamilyLabelCannotSupplyCurve(t *testing.T) {
	f := model.Finding{RuleID: "ecc", Algorithm: "ECC/ECDSA/ECDH/X25519", Evidence: "ec.generate_private_key(curve)"}
	assessment, _ := assess(f, EvaluationContext{At: time.Now()})
	if assessment.Status != model.Gray || assessment.StrengthBits != 0 {
		t.Fatal("family label supplied curve strength")
	}
	if p := extractCryptographicParameters(f, assessment); p != nil && p.Curve != "" {
		t.Fatal("family label supplied typed curve")
	}
	f.Evidence = "ec.generate_private_key(ec.SECP256R1())"
	assessment, _ = assess(f, EvaluationContext{At: time.Now()})
	if assessment.Status != model.Green {
		t.Fatal("actual curve evidence lost")
	}
}
