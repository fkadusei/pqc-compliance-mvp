package policy

import (
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
)

// Expected answers are requirements, not snapshots of evaluator output.
func TestReportedFalseGreenCases(t *testing.T) {
	cases := []struct {
		name, rule, evidence string
		classical, overall   model.Status
	}{
		{"MD5 integrity", "md5", "hashlib.md5(payload)", model.Red, model.Red},
		{"SHA1 checksum", "sha1", "checksum := sha1.Sum(payload)", model.Gray, model.Gray},
		{"SHA1 hashing", "sha1", "sha1.Sum(payload)", model.Yellow, model.Gray},
		{"PBKDF2 weak", "pbkdf2", "pbkdf2.Key(password, salt, 999, 32, sha256.New)", model.Red, model.Red},
		{"PBKDF2 floor", "pbkdf2", "pbkdf2.Key(password, salt, 1000, 32, sha256.New)", model.Yellow, model.Gray},
		{"PBKDF2 larger", "pbkdf2", "pbkdf2.Key(password, salt, 100000, 32, sha256.New)", model.Yellow, model.Gray},
		{"PBKDF2 unknown", "pbkdf2", "pbkdf2.Key(password, salt, iterations, 32, sha256.New)", model.Gray, model.Gray},
		{"PRNG", "insecure-rng", "token := math/rand.Int63()", model.Red, model.Red},
		{"HMAC incomplete", "hmac", "hmac.New(sha256.New, key)", model.Gray, model.Gray},
		{"AES incomplete", "aes-gcm", "AESGCM(key)", model.Gray, model.Gray},
		{"ECB", "aes-ecb", "AES/ECB/PKCS5Padding", model.Red, model.Red},
		{"DES", "des", "des.NewCipher(key)", model.Red, model.Red},
		{"RC4", "rc4", "rc4.NewCipher(key)", model.Red, model.Red},
		{"nonce", "static-nonce", "aead.Seal(nil, make([]byte, 12), plaintext, nil)", model.Red, model.Red},
	}
	cov := model.Coverage{FilesDiscovered: 1, FilesScanned: 1}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := model.Finding{RuleID: c.rule, Algorithm: c.rule, Evidence: c.evidence, Status: model.Green, Confidence: "HIGH"}
			result := (classical.NISTBaseline{}).Evaluate([]model.Finding{f}, cov, 0)
			out := Annotate(result.Findings)
			if out[0].Status != model.Gray || out[0].Classical.Status != c.classical || out[0].Assessment.Status != c.overall {
				t.Fatalf("quantum=%s classical=%s overall=%s", out[0].Status, out[0].Classical.Status, out[0].Assessment.Status)
			}
			if Overall(out, cov, 0).Status != c.overall {
				t.Fatal("aggregate diverged")
			}
			if f.Status != model.Green || f.Assessment != nil {
				t.Fatal("mutated input")
			}
		})
	}
}

func TestAllRulesRequireAffirmativeQuantumEvidence(t *testing.T) {
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range db.Rules {
		if r.Status == model.Green {
			t.Fatalf("rule %s pre-approves evidence", r.ID)
		}
		f := model.Finding{RuleID: r.ID, Category: r.Category, QuantumRisk: r.QuantumRisk, Status: model.Green}
		if !r.QuantumRisk && QuantumStatus(f) != model.Gray {
			t.Fatal(r.ID)
		}
	}
}

func TestKnownFailureCannotBeDiluted(t *testing.T) {
	cov := model.Coverage{FilesScanned: 1}
	risk := model.Finding{QuantumRisk: true, Status: model.Red}
	pqc := model.Finding{Category: "post-quantum", Status: model.Green}
	for _, extra := range [][]model.Finding{nil, {pqc}, {pqc, {Status: model.Green}}, {pqc, {Status: model.Gray}}} {
		fs := append([]model.Finding{risk}, extra...)
		if Evaluate(fs, cov, 0) != model.Red || Overall(fs, cov, 1).Status != model.Red {
			t.Fatal("failure diluted")
		}
	}
	risk.Suppressed = true
	if Overall([]model.Finding{risk, pqc}, cov, 0).Status != model.Gray {
		t.Fatal("suppression created approval")
	}
}
