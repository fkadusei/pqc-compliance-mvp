package execution

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestHybridResultSubmissionRequiresBothSignatures(t *testing.T) {
	_, legacy, _ := validAcceptanceFixture(t)
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, ed25519.SeedSize))
	submission, err := SignHybridResultSubmission(mlPrivate, edPrivate, legacy.LeaseID, legacy.LeaseAttempt, legacy.IdempotencyKey, "ml-key-001", "ed-key-001", legacy.SignedAt, legacy.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHybridResultSubmission(submission, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*HybridResultSubmission)
		want   string
	}{
		{"ML-DSA signature", func(s *HybridResultSubmission) { s.Signatures[0].Signature[0] ^= 1 }, "ML-DSA-65"},
		{"Ed25519 signature", func(s *HybridResultSubmission) { s.Signatures[1].Signature[0] ^= 1 }, "Ed25519"},
		{"envelope", func(s *HybridResultSubmission) { s.Envelope.Report.Conclusion = "tampered" }, "signature"},
		{"profile", func(s *HybridResultSubmission) { s.SignatureProfile = "ML-DSA-65-only" }, "profile"},
		{"signer order", func(s *HybridResultSubmission) { s.Signatures[0], s.Signatures[1] = s.Signatures[1], s.Signatures[0] }, "ordered"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			changed := deepCopyHybrid(t, submission)
			test.mutate(&changed)
			if err := VerifyHybridResultSubmission(changed, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q rejection, got %v", test.want, err)
			}
		})
	}
}

func TestHybridResultSubmissionStrictJSONRoundTrip(t *testing.T) {
	_, legacy, _ := validAcceptanceFixture(t)
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x32}, ed25519.SeedSize))
	submission, err := SignHybridResultSubmission(mlPrivate, edPrivate, legacy.LeaseID, legacy.LeaseAttempt, legacy.IdempotencyKey, "ml-key-002", "ed-key-002", legacy.SignedAt, legacy.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHybridResultSubmission(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyHybridResultSubmission(parsed, mlPublic, edPrivate.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["private_key"] = "forbidden"
	malformed, _ := json.Marshal(raw)
	if _, err := ParseHybridResultSubmission(malformed); err == nil {
		t.Fatal("unknown private_key field unexpectedly accepted")
	}
}

func TestValidateRunnerPublicKeySupportsOnlyProfileAlgorithms(t *testing.T) {
	mlPublic, mlPrivate := deterministicMLDSA65Key()
	edPublic := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x41}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	for _, test := range []struct {
		name      string
		algorithm string
		key       []byte
		wantError bool
	}{
		{"Ed25519", SignatureEd25519, edPublic, false},
		{"ML-DSA-65", SignatureMLDSA65, mlPublic.Bytes(), false},
		{"unsupported algorithm", "ML-DSA-44", mlPublic.Bytes(), true},
		{"algorithm substitution", SignatureEd25519, mlPublic.Bytes(), true},
		{"truncated ML-DSA-65", SignatureMLDSA65, mlPublic.Bytes()[:100], true},
		{"ML-DSA-65 private key", SignatureMLDSA65, mlPrivate.Bytes(), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateRunnerPublicKey(test.algorithm, test.key)
			if (err != nil) != test.wantError {
				t.Fatalf("error=%v wantError=%v", err, test.wantError)
			}
		})
	}
}

func deterministicMLDSA65Key() (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return mldsa65.NewKeyFromSeed(&seed)
}

func deepCopyHybrid(t *testing.T, submission HybridResultSubmission) HybridResultSubmission {
	t.Helper()
	data, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	var copied HybridResultSubmission
	if err := json.Unmarshal(data, &copied); err != nil {
		t.Fatal(err)
	}
	return copied
}
