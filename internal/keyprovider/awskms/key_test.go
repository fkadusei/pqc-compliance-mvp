package awskms

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/worker"
)

const (
	testMLARN = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
	testEdARN = "arn:aws:kms:us-east-1:111122223333:key/66666666-7777-8888-9999-000000000000"
)

type fakeKey struct {
	spec      types.KeySpec
	algorithm types.SigningAlgorithmSpec
	publicDER []byte
}

type fakeAPI struct {
	keys       map[string]fakeKey
	sign       func(*kms.SignInput) ([]byte, error)
	signInputs []*kms.SignInput
}

func (client *fakeAPI) DescribeKey(_ context.Context, input *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	key, ok := client.keys[aws.ToString(input.KeyId)]
	if !ok {
		return nil, errors.New("not found")
	}
	return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{
		Arn: aws.String(aws.ToString(input.KeyId)), Enabled: true, KeySpec: key.spec,
		KeyState: types.KeyStateEnabled, KeyUsage: types.KeyUsageTypeSignVerify,
		KeyManager: types.KeyManagerTypeCustomer, Origin: types.OriginTypeAwsKms,
		SigningAlgorithms: []types.SigningAlgorithmSpec{key.algorithm},
	}}, nil
}

func (client *fakeAPI) GetPublicKey(_ context.Context, input *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	key, ok := client.keys[aws.ToString(input.KeyId)]
	if !ok {
		return nil, errors.New("not found")
	}
	return &kms.GetPublicKeyOutput{KeyId: aws.String(aws.ToString(input.KeyId)), KeySpec: key.spec,
		KeyUsage: types.KeyUsageTypeSignVerify, SigningAlgorithms: []types.SigningAlgorithmSpec{key.algorithm},
		PublicKey: append([]byte(nil), key.publicDER...)}, nil
}

func (client *fakeAPI) Sign(_ context.Context, input *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	owned := *input
	owned.Message = append([]byte(nil), input.Message...)
	client.signInputs = append(client.signInputs, &owned)
	signature, err := client.sign(input)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{KeyId: aws.String(aws.ToString(input.KeyId)), SigningAlgorithm: input.SigningAlgorithm,
		Signature: append([]byte(nil), signature...)}, nil
}

func TestAWSKMSKeysPreserveHybridProfileThroughExternalMu(t *testing.T) {
	mlPublic, mlPrivate := deterministicMLKey()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	edPublic := edPrivate.Public().(ed25519.PublicKey)
	client := &fakeAPI{keys: map[string]fakeKey{
		testMLARN: {spec: types.KeySpecMlDsa65, algorithm: types.SigningAlgorithmSpecMlDsaShake256, publicDER: marshalSPKI(t, mlDSA65OID, mlPublic.Bytes())},
		testEdARN: {spec: types.KeySpecEccNistEdwards25519, algorithm: types.SigningAlgorithmSpecEd25519Sha512, publicDER: marshalEd25519(t, edPublic)},
	}}
	mlKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ml-kms-001", KMSKeyARN: testMLARN,
		Algorithm: execution.SignatureMLDSA65, OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	edKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ed-kms-001", KMSKeyARN: testEdARN,
		Algorithm: execution.SignatureEd25519, OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := worker.NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatal(err)
	}
	envelope := validEnvelope()
	signedAt := time.Date(2026, time.August, 15, 12, 0, 0, 0, time.UTC)
	plan, err := execution.PrepareHybridResultSigning("lease-001", 1, "12345678901234567890123456789012",
		"ml-kms-001", "ed-kms-001", signedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	mlMessage, mlContext := plan.MLDSA65Input()
	expectedMu, err := externalMu(mlPublic.Bytes(), mlContext, mlMessage)
	if err != nil {
		t.Fatal(err)
	}
	mlSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPrivate, mlMessage, mlContext, true, mlSignature); err != nil {
		t.Fatal(err)
	}
	client.sign = func(input *kms.SignInput) ([]byte, error) {
		switch aws.ToString(input.KeyId) {
		case testMLARN:
			if input.MessageType != types.MessageTypeExternalMu || input.SigningAlgorithm != types.SigningAlgorithmSpecMlDsaShake256 || !bytes.Equal(input.Message, expectedMu) {
				t.Fatal("ML-DSA request did not preserve the profile through EXTERNAL_MU")
			}
			return mlSignature, nil
		case testEdARN:
			if input.MessageType != types.MessageTypeRaw || input.SigningAlgorithm != types.SigningAlgorithmSpecEd25519Sha512 || !bytes.Equal(input.Message, plan.Ed25519Input()) {
				t.Fatal("Ed25519 request did not preserve pure signing")
			}
			return ed25519.Sign(edPrivate, input.Message), nil
		default:
			return nil, errors.New("unexpected key")
		}
	}
	submission, err := signer.Sign(t.Context(), "lease-001", 1, "12345678901234567890123456789012", signedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if len(client.signInputs) != 2 {
		t.Fatalf("sign calls=%d", len(client.signInputs))
	}
	if err := execution.VerifyHybridResultSubmission(submission, mlPublic, edPublic); err != nil {
		t.Fatalf("KMS-backed hybrid submission did not verify locally: %v", err)
	}
}

func TestAWSKMSKeyRejectsMutableOrSubstitutedAuthority(t *testing.T) {
	mlPublic, _ := deterministicMLKey()
	valid := fakeKey{spec: types.KeySpecMlDsa65, algorithm: types.SigningAlgorithmSpecMlDsaShake256, publicDER: marshalSPKI(t, mlDSA65OID, mlPublic.Bytes())}
	tests := []struct {
		name   string
		arn    string
		mutate func(*fakeKey)
	}{
		{name: "alias", arn: "alias/pqcscan-result"},
		{name: "wrong key spec", arn: testMLARN, mutate: func(key *fakeKey) { key.spec = types.KeySpecMlDsa44 }},
		{name: "wrong public algorithm", arn: testMLARN, mutate: func(key *fakeKey) {
			key.publicDER = marshalSPKI(t, ed25519OID, bytes.Repeat([]byte{1}, ed25519.PublicKeySize))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key := valid
			if test.mutate != nil {
				test.mutate(&key)
			}
			client := &fakeAPI{keys: map[string]fakeKey{test.arn: key}}
			if _, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ml-kms-001", KMSKeyARN: test.arn,
				Algorithm: execution.SignatureMLDSA65, OperationTimeout: 5 * time.Second}); err == nil {
				t.Fatal("unsafe KMS key configuration accepted")
			}
		})
	}
}

func TestAWSKMSDescriptorAndProviderResponsesAreDefensive(t *testing.T) {
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
	client := &fakeAPI{keys: map[string]fakeKey{testEdARN: {
		spec: types.KeySpecEccNistEdwards25519, algorithm: types.SigningAlgorithmSpecEd25519Sha512,
		publicDER: marshalEd25519(t, edPrivate.Public().(ed25519.PublicKey)),
	}}}
	key, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ed-kms-001", KMSKeyARN: testEdARN,
		Algorithm: execution.SignatureEd25519, OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	first := key.Descriptor()
	first.PublicKey[0] ^= 1
	second := key.Descriptor()
	if bytes.Equal(first.PublicKey, second.PublicKey) || second.Provider != providerID || second.Protection != worker.CustodyProviderAssertedNonExportable {
		t.Fatal("descriptor exposed mutable state or lost custody metadata")
	}
}

func TestExternalMuMatchesIndependentFIPS204Vector(t *testing.T) {
	publicKey := append(bytes.Repeat(sequence256(), 7), sequence160()...)
	mu, err := externalMu(publicKey, []byte("pqcscan-result-submission-v1"), []byte("canonical-result-claims"))
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hex.DecodeString("416f94fd4a12320e195037d96fd17837f5d2ebca43dc6e4cfc02fd78281aec0e164638904266a37bd87c203ad6da5d4bef40788a7c9e4405e81666512e420441")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mu, expected) {
		t.Fatalf("external mu=%x", mu)
	}
	if _, err := externalMu(publicKey, bytes.Repeat([]byte{1}, 256), []byte("message")); err == nil {
		t.Fatal("oversized ML-DSA context accepted")
	}
}

func deterministicMLKey() (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	var seed [mldsa65.SeedSize]byte
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	return mldsa65.NewKeyFromSeed(&seed)
}

func sequence256() []byte {
	value := make([]byte, 256)
	for index := range value {
		value[index] = byte(index)
	}
	return value
}

func sequence160() []byte { return sequence256()[:160] }

func marshalSPKI(t *testing.T, oid asn1.ObjectIdentifier, publicKey []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(subjectPublicKeyInfo{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		SubjectPublicKey: asn1.BitString{Bytes: append([]byte(nil), publicKey...), BitLength: len(publicKey) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func marshalEd25519(t *testing.T, publicKey ed25519.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func validEnvelope() execution.ScanResultEnvelope {
	started := time.Date(2026, time.August, 15, 11, 58, 0, 0, time.UTC)
	completed := started.Add(time.Minute)
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	report := model.Report{SchemaVersion: "1.4.0", ToolVersion: "0.24.0", GeneratedAt: completed,
		Target: "example/service@0123456789abcdef0123456789abcdef01234567",
		Asset: model.Asset{ID: "service", Name: "Service", Type: "repository", Platform: "Kubernetes", LastScanned: completed,
			Owner: &model.Owner{Name: "Alex Morgan", Email: "alex@example.com", Team: "Platform"}},
		Status: model.Gray, Summary: map[model.Status]int{model.Gray: 0}, Findings: []model.Finding{}, CBOM: []model.Component{},
		Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}}
	return execution.ScanResultEnvelope{SchemaVersion: execution.ResultSchemaVersion, JobID: "job-001", OrganizationID: "organization-001",
		AssetID: "service", Outcome: execution.OutcomeCompleted,
		Runner:    execution.RunnerIdentity{ID: "runner-001", Version: "0.24.0", Mode: execution.ExecutionManaged},
		StartedAt: started, CompletedAt: completed,
		Target:   execution.TargetIdentity{Kind: "repository", RepositoryID: "example/service", CommitSHA: "0123456789abcdef0123456789abcdef01234567"},
		Ruleset:  execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: digest},
		Policy:   execution.PolicyRef{Name: "pqc-readiness", Version: "1.0.0", Digest: digest},
		Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, Report: report}
}
