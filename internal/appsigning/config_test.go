package appsigning

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/example/pqcscan/internal/keyprovider/awskmsapp"
)

const testKMSARN = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"

type configFakeKMS struct {
	private *rsa.PrivateKey
	public  []byte
}

func (client *configFakeKMS) DescribeKey(context.Context, *kms.DescribeKeyInput,
	...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{Arn: aws.String(testKMSARN), Enabled: true,
		KeySpec: types.KeySpecRsa2048, KeyUsage: types.KeyUsageTypeSignVerify, KeyState: types.KeyStateEnabled,
		KeyManager: types.KeyManagerTypeCustomer, Origin: types.OriginTypeExternal,
		ExpirationModel: types.ExpirationModelTypeKeyMaterialDoesNotExpire, MultiRegion: aws.Bool(false),
		SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPkcs1V15Sha256}}}, nil
}

func (client *configFakeKMS) GetPublicKey(_ context.Context, input *kms.GetPublicKeyInput,
	_ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return &kms.GetPublicKeyOutput{KeyId: aws.String(aws.ToString(input.KeyId)), KeySpec: types.KeySpecRsa2048,
		KeyUsage:          types.KeyUsageTypeSignVerify,
		SigningAlgorithms: []types.SigningAlgorithmSpec{types.SigningAlgorithmSpecRsassaPkcs1V15Sha256},
		PublicKey:         append([]byte(nil), client.public...)}, nil
}

func (client *configFakeKMS) Sign(_ context.Context, input *kms.SignInput,
	_ ...func(*kms.Options)) (*kms.SignOutput, error) {
	signature, err := rsa.SignPKCS1v15(rand.Reader, client.private, crypto.SHA256, input.Message)
	return &kms.SignOutput{KeyId: aws.String(aws.ToString(input.KeyId)), SigningAlgorithm: input.SigningAlgorithm,
		Signature: signature}, err
}

func TestBuildAWSKMSImportedRSAUsesOnlyWorkloadConfiguration(t *testing.T) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	client := &configFakeKMS{private: private, public: public}
	fingerprint := sha256.Sum256(public)
	fingerprintText := base64.StdEncoding.EncodeToString(fingerprint[:])
	loads := 0
	signer, err := BuildWithAWSClientLoader(t.Context(), Config{Adapter: AdapterAWSKMSImportedRSA,
		AWSKMS: &AWSKMSConfig{Region: "us-east-1", KeyARN: testKMSARN, PublicKeySHA256: fingerprintText,
			OperationTimeoutSeconds: 5}},
		func(_ context.Context, region string) (awskmsapp.API, error) {
			loads++
			if region != "us-east-1" {
				t.Fatalf("region=%q", region)
			}
			return client, nil
		})
	if err != nil || signer == nil || loads != 1 {
		t.Fatalf("signer=%T loads=%d error=%v", signer, loads, err)
	}
}

func TestBuildNeverFallsBackBetweenAdapters(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(keyFile, []byte("not a private key"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := map[string]Config{
		"AWS with file": {Adapter: AdapterAWSKMSImportedRSA, DevelopmentKeyFile: keyFile,
			AWSKMS: &AWSKMSConfig{Region: "us-east-1", KeyARN: testKMSARN, PublicKeySHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", OperationTimeoutSeconds: 5}},
		"AWS without config": {Adapter: AdapterAWSKMSImportedRSA},
		"development with AWS": {Adapter: AdapterDevelopmentRSAFile, DevelopmentKeyFile: keyFile,
			AWSKMS: &AWSKMSConfig{Region: "us-east-1", KeyARN: testKMSARN, PublicKeySHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", OperationTimeoutSeconds: 5}},
		"unknown": {Adapter: "automatic"},
	}
	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			loads := 0
			_, err := BuildWithAWSClientLoader(t.Context(), config, func(context.Context, string) (awskmsapp.API, error) {
				loads++
				return nil, errors.New("provider")
			})
			if err == nil || loads != 0 {
				t.Fatalf("error=%v loads=%d", err, loads)
			}
		})
	}
}

func TestBuildClosesAWSLoaderDetail(t *testing.T) {
	_, err := BuildWithAWSClientLoader(t.Context(), Config{Adapter: AdapterAWSKMSImportedRSA,
		AWSKMS: &AWSKMSConfig{Region: "us-east-1", KeyARN: testKMSARN,
			PublicKeySHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", OperationTimeoutSeconds: int((5 * time.Second) / time.Second)}},
		func(context.Context, string) (awskmsapp.API, error) { return nil, errors.New("SECRET-CANARY") })
	if err == nil || err.Error() != "App signing: AWS workload configuration unavailable" {
		t.Fatalf("closed loader error=%v", err)
	}
}
