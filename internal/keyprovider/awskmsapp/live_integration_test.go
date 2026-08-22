//go:build aws_kms_app_integration

package awskmsapp

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"os"
	"strings"
	"testing"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

const (
	liveRegionEnvironment      = "PQC_AWS_REGION"
	liveKeyEnvironment         = "PQC_AWS_KMS_GITHUB_APP_KEY_ARN"
	liveFingerprintEnvironment = "PQC_GITHUB_APP_PUBLIC_KEY_SHA256"
)

// TestLiveAWSKMSGitHubAppSigning qualifies only the imported-key KMS signing
// path. It never contacts GitHub or emits a JWT, digest, signature, public key,
// credential, provider response, or private material.
func TestLiveAWSKMSGitHubAppSigning(t *testing.T) {
	region := requiredLiveEnvironment(t, liveRegionEnvironment)
	keyARN := requiredLiveEnvironment(t, liveKeyEnvironment)
	fingerprint := requiredLiveEnvironment(t, liveFingerprintEnvironment)
	configuration, err := awsconfig.LoadDefaultConfig(t.Context(), awsconfig.WithRegion(region))
	if err != nil {
		t.Fatal("load AWS workload configuration")
	}
	signer, err := NewSigner(t.Context(), kms.NewFromConfig(configuration), Config{Region: region,
		KMSKeyARN: keyARN, ExpectedPublicKeySHA256: fingerprint, OperationTimeout: 15 * time.Second})
	if err != nil {
		t.Fatalf("qualify imported GitHub App KMS key: %v", err)
	}
	digest := sha256.Sum256([]byte("pqcscan-aws-kms-github-app-live-qualification-v1"))
	signature, err := signer.SignRS256Digest(t.Context(), digest)
	if err != nil {
		t.Fatalf("sign live GitHub App qualification digest: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(signer.RS256PublicKey(), crypto.SHA256, digest[:], signature); err != nil {
		t.Fatal("verify live AWS KMS signature outside KMS")
	}
}

func requiredLiveEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		t.Fatalf("%s is required for the explicit AWS KMS App integration test", name)
	}
	return value
}
