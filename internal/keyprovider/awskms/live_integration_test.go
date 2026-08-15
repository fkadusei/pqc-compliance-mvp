//go:build aws_kms_integration

package awskms

import (
	"crypto/ed25519"
	"os"
	"testing"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/worker"
)

const (
	liveRegionEnvironment = "PQC_AWS_REGION"
	liveMLARNEnvironment  = "PQC_AWS_KMS_ML_DSA_65_KEY_ARN"
	liveEdARNEnvironment  = "PQC_AWS_KMS_ED25519_KEY_ARN"
)

// TestLiveAWSKMSHybridResultSigning is intentionally excluded from ordinary
// tests. The explicit build tag turns missing configuration into a failure so
// a requested qualification run cannot silently report a skip as success.
func TestLiveAWSKMSHybridResultSigning(t *testing.T) {
	region := requiredLiveEnvironment(t, liveRegionEnvironment)
	mlARN := requiredLiveEnvironment(t, liveMLARNEnvironment)
	edARN := requiredLiveEnvironment(t, liveEdARNEnvironment)

	configuration, err := awsconfig.LoadDefaultConfig(t.Context(), awsconfig.WithRegion(region))
	if err != nil {
		t.Fatal("load AWS workload configuration")
	}
	client := kms.NewFromConfig(configuration)
	operationTimeout := 15 * time.Second
	mlKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "live-ml-dsa-65-v1", KMSKeyARN: mlARN,
		Algorithm: execution.SignatureMLDSA65, OperationTimeout: operationTimeout})
	if err != nil {
		t.Fatalf("qualify ML-DSA-65 key: %v", err)
	}
	edKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "live-ed25519-v1", KMSKeyARN: edARN,
		Algorithm: execution.SignatureEd25519, OperationTimeout: operationTimeout})
	if err != nil {
		t.Fatalf("qualify Ed25519 key: %v", err)
	}
	signer, err := worker.NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatalf("construct KMS hybrid signer: %v", err)
	}
	signedAt := time.Now().UTC()
	submission, err := signer.Sign(t.Context(), "live-qualification-lease", 1,
		"live-qualification-1234567890123456", signedAt, validEnvelope())
	if err != nil {
		t.Fatalf("sign live hybrid submission: %v", err)
	}

	var mlPublic mldsa65.PublicKey
	if err := mlPublic.UnmarshalBinary(mlKey.Descriptor().PublicKey); err != nil {
		t.Fatal("decode qualified ML-DSA-65 public key")
	}
	edPublic := ed25519.PublicKey(edKey.Descriptor().PublicKey)
	if err := execution.VerifyHybridResultSubmission(submission, &mlPublic, edPublic); err != nil {
		t.Fatalf("verify live AWS KMS submission outside KMS: %v", err)
	}
}

func requiredLiveEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required for the explicit AWS KMS integration test", name)
	}
	return value
}
