package gcpkmsdeploy

import (
	"os"
	"strings"
	"testing"
)

func TestQualificationTerraformGuardrails(t *testing.T) {
	contents, err := os.ReadFile("main.tf")
	if err != nil {
		t.Fatalf("read qualification Terraform: %v", err)
	}
	template := string(contents)
	required := []string{
		`algorithm        = "PQ_SIGN_ML_DSA_65_EXTERNAL_MU"`,
		`algorithm        = "EC_SIGN_ED25519"`,
		`purpose                    = "ASYMMETRIC_SIGN"`,
		"prevent_destroy = true",
		`"cloudkms.cryptoKeys.get"`,
		`"cloudkms.cryptoKeyVersions.get"`,
		`"cloudkms.cryptoKeyVersions.viewPublicKey"`,
		`"cloudkms.cryptoKeyVersions.useToSign"`,
		`member        = "serviceAccount:${var.worker_service_account_email}"`,
	}
	for _, value := range required {
		if !strings.Contains(template, value) {
			t.Errorf("qualification Terraform is missing guardrail %q", value)
		}
	}
	if count := strings.Count(template, `resource "google_kms_crypto_key"`); count != 2 {
		t.Errorf("qualification Terraform contains %d KMS keys, want 2", count)
	}
	if count := strings.Count(template, "prevent_destroy = true"); count != 2 {
		t.Errorf("qualification Terraform protects %d keys, want 2", count)
	}
	if count := strings.Count(template, `    "cloudkms.`); count != 4 {
		t.Errorf("qualification role contains %d Cloud KMS permissions, want exactly 4", count)
	}
	for _, forbidden := range []string{
		"google_service_account_key", "cloudkms.cryptoKeys.create", "cloudkms.cryptoKeys.update",
		"cloudkms.cryptoKeyVersions.destroy", "cloudkms.cryptoKeyVersions.create", "roles/cloudkms.admin",
	} {
		if strings.Contains(template, forbidden) {
			t.Errorf("qualification Terraform contains forbidden authority %q", forbidden)
		}
	}
}
