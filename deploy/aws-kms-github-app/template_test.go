package awskmsgithubappdeploy

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestTemplateIsImportedSigningOnlyAndLeastPrivilege(t *testing.T) {
	contents, err := os.ReadFile("cloudformation.yaml")
	if err != nil {
		t.Fatal(err)
	}
	template := string(contents)
	for _, required := range []string{
		"Type: AWS::KMS::Key",
		"DeletionPolicy: Retain",
		"UpdateReplacePolicy: Retain",
		"KeySpec: !Ref RSAKeySpec",
		"KeyUsage: SIGN_VERIFY",
		"MultiRegion: false",
		"Origin: EXTERNAL",
		"PendingWindowInDays: 30",
		"AWS: !Ref BrokerRoleArn",
		"AWS: !Ref KeyImporterRoleArn",
		"kms:MessageType: DIGEST",
		"kms:SigningAlgorithm: RSASSA_PKCS1_V1_5_SHA_256",
		"kms:WrappingAlgorithm: RSA_AES_KEY_WRAP_SHA_256",
		"kms:WrappingKeySpec: RSA_4096",
		"Sid: AllowExactCustodianMetadata",
		"Sid: AllowExactCustodianNonExpiringImport",
		"kms:ExpirationModel: KEY_MATERIAL_DOES_NOT_EXPIRE",
		"kms:ImportKeyMaterial",
		"SeparateCustodianAndRuntimeRoles",
	} {
		if !strings.Contains(template, required) {
			t.Errorf("template is missing %q", required)
		}
	}
	if count := strings.Count(template, "Type: AWS::KMS::Key"); count != 1 {
		t.Errorf("KMS key count=%d want=1", count)
	}
	if count := strings.Count(template, "kms:Sign"); count != 2 {
		// One action plus one condition-key occurrence.
		t.Errorf("kms:Sign occurrences=%d want=2", count)
	}
	for _, forbidden := range []string{
		"AWS::IAM::User", "AWS::IAM::AccessKey", "AWS::IAM::Role", "AWS::KMS::Alias",
		"kms:CreateGrant", "kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DeleteImportedKeyMaterial",
		"KEY_MATERIAL_EXPIRES", "SecretAccessKey", "PrivateKey", "private_key", "BEGIN RSA PRIVATE KEY",
	} {
		if strings.Contains(template, forbidden) {
			t.Errorf("template contains forbidden authority or material %q", forbidden)
		}
	}
	if regexp.MustCompile(`\b[0-9]{12}\b`).MatchString(template) {
		t.Error("template contains a literal AWS account ID")
	}
}

func TestGuardPolicyCoversCustodyBoundary(t *testing.T) {
	contents, err := os.ReadFile("aws-kms-github-app.guard")
	if err != nil {
		t.Fatal(err)
	}
	policy := string(contents)
	for _, rule := range []string{
		"rule imported_github_app_key_is_signing_only_and_retained",
		"rule rsa_key_spec_is_closed",
		"rule broker_has_exact_rs256_digest_authority",
		"rule importer_is_separate_and_wrapping_is_strong",
		"rule template_creates_no_standing_credentials_or_mutable_alias",
	} {
		if !strings.Contains(policy, rule) {
			t.Errorf("Guard policy is missing %q", rule)
		}
	}
}
