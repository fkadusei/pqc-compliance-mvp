//go:build google_cloud_kms_integration

package gcpkms

import (
	"crypto/ed25519"
	"os"
	"testing"
	"time"

	cloudkms "cloud.google.com/go/kms/apiv1"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/worker"
)

const (
	liveMLVersionEnvironment  = "PQC_GOOGLE_KMS_ML_DSA_65_KEY_VERSION"
	liveEdVersionEnvironment  = "PQC_GOOGLE_KMS_ED25519_KEY_VERSION"
	liveProtectionEnvironment = "PQC_GOOGLE_KMS_PROTECTION_LEVEL"
)

// TestLiveGoogleCloudKMSHybridResultSigning is deliberately excluded from
// ordinary tests. Selecting the build tag makes missing configuration fail so
// a requested provider qualification cannot silently report a skip as success.
func TestLiveGoogleCloudKMSHybridResultSigning(t *testing.T) {
	mlVersion := requiredLiveEnvironment(t, liveMLVersionEnvironment)
	edVersion := requiredLiveEnvironment(t, liveEdVersionEnvironment)
	protection := requiredLiveEnvironment(t, liveProtectionEnvironment)

	client, err := cloudkms.NewKeyManagementClient(t.Context())
	if err != nil {
		t.Fatal("initialize Google Cloud KMS workload client")
	}
	t.Cleanup(func() { _ = client.Close() })
	operationTimeout := 15 * time.Second
	mlKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "live-ml-dsa-65-v1", KeyVersionName: mlVersion,
		Algorithm: execution.SignatureMLDSA65, ProtectionLevel: protection, OperationTimeout: operationTimeout})
	if err != nil {
		t.Fatalf("qualify ML-DSA-65 key version: %v", err)
	}
	edKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "live-ed25519-v1", KeyVersionName: edVersion,
		Algorithm: execution.SignatureEd25519, ProtectionLevel: protection, OperationTimeout: operationTimeout})
	if err != nil {
		t.Fatalf("qualify Ed25519 key version: %v", err)
	}
	signer, err := worker.NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatalf("construct Google Cloud KMS hybrid signer: %v", err)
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
		t.Fatalf("verify live Google Cloud KMS submission outside KMS: %v", err)
	}
}

func requiredLiveEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required for the explicit Google Cloud KMS integration test", name)
	}
	return value
}
