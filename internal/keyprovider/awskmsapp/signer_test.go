package awskmsapp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const testKeyARN = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"

type fakeAPI struct {
	metadata *types.KeyMetadata
	public   []byte
	private  *rsa.PrivateKey
	sign     func(*kms.SignInput) (*kms.SignOutput, error)
	inputs   []*kms.SignInput
}

func (client *fakeAPI) DescribeKey(_ context.Context, _ *kms.DescribeKeyInput,
	_ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if client.metadata == nil {
		return nil, errors.New("SECRET-CANARY describe")
	}
	copyValue := *client.metadata
	copyValue.SigningAlgorithms = append([]types.SigningAlgorithmSpec(nil), client.metadata.SigningAlgorithms...)
	return &kms.DescribeKeyOutput{KeyMetadata: &copyValue}, nil
}

func (client *fakeAPI) GetPublicKey(_ context.Context, input *kms.GetPublicKeyInput,
	_ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return &kms.GetPublicKeyOutput{KeyId: aws.String(aws.ToString(input.KeyId)), KeySpec: client.metadata.KeySpec,
		KeyUsage:          types.KeyUsageTypeSignVerify,
		SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPkcs1V15Sha256},
		PublicKey:         append([]byte(nil), client.public...)}, nil
}

func (client *fakeAPI) Sign(_ context.Context, input *kms.SignInput,
	_ ...func(*kms.Options)) (*kms.SignOutput, error) {
	owned := *input
	owned.Message = append([]byte(nil), input.Message...)
	client.inputs = append(client.inputs, &owned)
	if client.sign != nil {
		return client.sign(input)
	}
	signature, err := rsa.SignPKCS1v15(rand.Reader, client.private, crypto.SHA256, input.Message)
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{KeyId: aws.String(aws.ToString(input.KeyId)), SigningAlgorithm: input.SigningAlgorithm,
		Signature: signature}, nil
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeAPI{private: private, public: public, metadata: &types.KeyMetadata{
		Arn: aws.String(testKeyARN), Enabled: true, KeySpec: types.KeySpecRsa2048,
		KeyUsage: types.KeyUsageTypeSignVerify, KeyState: types.KeyStateEnabled,
		KeyManager: types.KeyManagerTypeCustomer, Origin: types.OriginTypeExternal,
		ExpirationModel: types.ExpirationModelTypeKeyMaterialDoesNotExpire, MultiRegion: aws.Bool(false),
		SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPkcs1V15Sha256},
	}}
}

func validSignerConfig(client *fakeAPI) Config {
	fingerprint := sha256.Sum256(client.public)
	return Config{Region: "us-east-1", KMSKeyARN: testKeyARN,
		ExpectedPublicKeySHA256: base64.StdEncoding.EncodeToString(fingerprint[:]), OperationTimeout: 5 * time.Second}
}

func TestSignerPinsImportedRSAAndSignsExactDigest(t *testing.T) {
	client := newFakeAPI(t)
	signer, err := NewSigner(t.Context(), client, validSignerConfig(client))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("header.payload"))
	signature, err := signer.SignRS256Digest(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(client.inputs) != 1 || aws.ToString(client.inputs[0].KeyId) != testKeyARN ||
		client.inputs[0].MessageType != types.MessageTypeDigest ||
		client.inputs[0].SigningAlgorithm != types.SigningAlgorithmSpecRsassaPkcs1V15Sha256 ||
		!bytes.Equal(client.inputs[0].Message, digest[:]) {
		t.Fatalf("unexpected Sign request: %+v", client.inputs)
	}
	if err := rsa.VerifyPKCS1v15(signer.RS256PublicKey(), crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("signature did not verify outside KMS: %v", err)
	}
	first := signer.RS256PublicKey()
	first.N.SetInt64(3)
	if signer.RS256PublicKey().N.BitLen() != 2048 {
		t.Fatal("public key accessor exposed mutable signer state")
	}
}

func TestSignerRejectsUnsafeOrIncompatibleKeyAuthority(t *testing.T) {
	tests := []struct {
		name   string
		region string
		arn    string
		mutate func(*types.KeyMetadata)
	}{
		{name: "alias", region: "us-east-1", arn: "alias/github-app"},
		{name: "wrong region", region: "us-west-2", arn: testKeyARN},
		{name: "AWS generated", region: "us-east-1", arn: testKeyARN, mutate: func(value *types.KeyMetadata) { value.Origin = types.OriginTypeAwsKms }},
		{name: "expiring import", region: "us-east-1", arn: testKeyARN, mutate: func(value *types.KeyMetadata) { value.ExpirationModel = types.ExpirationModelTypeKeyMaterialExpires }},
		{name: "disabled", region: "us-east-1", arn: testKeyARN, mutate: func(value *types.KeyMetadata) { value.Enabled = false; value.KeyState = types.KeyStateDisabled }},
		{name: "multi region", region: "us-east-1", arn: testKeyARN, mutate: func(value *types.KeyMetadata) { value.MultiRegion = aws.Bool(true) }},
		{name: "wrong usage", region: "us-east-1", arn: testKeyARN, mutate: func(value *types.KeyMetadata) { value.KeyUsage = types.KeyUsageTypeEncryptDecrypt }},
		{name: "wrong algorithm", region: "us-east-1", arn: testKeyARN, mutate: func(value *types.KeyMetadata) {
			value.SigningAlgorithms = []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPssSha256}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newFakeAPI(t)
			if test.mutate != nil {
				test.mutate(client.metadata)
			}
			config := validSignerConfig(client)
			config.Region, config.KMSKeyARN = test.region, test.arn
			if _, err := NewSigner(t.Context(), client, config); err == nil || strings.Contains(err.Error(), "CANARY") {
				t.Fatalf("unsafe key error=%v", err)
			}
		})
	}
}

func TestSignerRejectsSubstitutedOrInvalidProviderResponse(t *testing.T) {
	client := newFakeAPI(t)
	signer, err := NewSigner(t.Context(), client, validSignerConfig(client))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("claims"))
	client.sign = func(input *kms.SignInput) (*kms.SignOutput, error) {
		return &kms.SignOutput{KeyId: aws.String("arn:aws:kms:us-east-1:111122223333:key/substituted"),
			SigningAlgorithm: input.SigningAlgorithm, Signature: make([]byte, client.private.Size())}, nil
	}
	if _, err := signer.SignRS256Digest(t.Context(), digest); err == nil || strings.Contains(err.Error(), "substituted") {
		t.Fatalf("substituted response error=%v", err)
	}
	client.sign = func(*kms.SignInput) (*kms.SignOutput, error) { return nil, errors.New("SECRET-CANARY provider") }
	if _, err := signer.SignRS256Digest(t.Context(), digest); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("provider error leaked: %v", err)
	}
}

func TestSignerRejectsPublicKeySpecSubstitution(t *testing.T) {
	client := newFakeAPI(t)
	client.metadata.KeySpec = types.KeySpecRsa3072
	if _, err := NewSigner(t.Context(), client, validSignerConfig(client)); err == nil {
		t.Fatal("RSA key-spec/public-key mismatch accepted")
	}
}

func TestSignerRejectsGitHubFingerprintSubstitution(t *testing.T) {
	client := newFakeAPI(t)
	config := validSignerConfig(client)
	config.ExpectedPublicKeySHA256 = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, sha256.Size))
	if _, err := NewSigner(t.Context(), client, config); err == nil {
		t.Fatal("substituted GitHub public-key fingerprint accepted")
	}
}
