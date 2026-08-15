package awskmsdeploy

import (
	"os"
	"strings"
	"testing"
)

func TestQualificationTemplateGuardrails(t *testing.T) {
	contents, err := os.ReadFile("cloudformation.yaml")
	if err != nil {
		t.Fatalf("read qualification template: %v", err)
	}
	template := string(contents)

	required := []string{
		"KeySpec: ML_DSA_65",
		"KeySpec: ECC_NIST_EDWARDS25519",
		"KeyUsage: SIGN_VERIFY",
		"Origin: AWS_KMS",
		"DeletionPolicy: Retain",
		"UpdateReplacePolicy: Retain",
		"AWS: !Ref WorkerRoleArn",
		"- kms:DescribeKey",
		"- kms:GetPublicKey",
		"- kms:Sign",
	}
	for _, value := range required {
		if !strings.Contains(template, value) {
			t.Errorf("qualification template is missing required guardrail %q", value)
		}
	}
	if count := strings.Count(template, "Type: AWS::KMS::Key"); count != 2 {
		t.Errorf("qualification template contains %d KMS keys, want 2", count)
	}
	if count := strings.Count(template, "KeyUsage: SIGN_VERIFY"); count != 2 {
		t.Errorf("qualification template contains %d signing-only key usages, want 2", count)
	}
	if count := strings.Count(template, "Origin: AWS_KMS"); count != 2 {
		t.Errorf("qualification template contains %d AWS KMS origins, want 2", count)
	}
	if count := strings.Count(template, "DeletionPolicy: Retain"); count != 2 {
		t.Errorf("qualification template contains %d retained deletion policies, want 2", count)
	}
	if count := strings.Count(template, "UpdateReplacePolicy: Retain"); count != 2 {
		t.Errorf("qualification template contains %d retained replacement policies, want 2", count)
	}
	if strings.Contains(template, "AWS::KMS::Alias") {
		t.Error("qualification template must not create mutable KMS aliases")
	}
	if count := strings.Count(template, "- kms:"); count != 6 {
		t.Errorf("qualification template contains %d worker action entries, want exactly 6", count)
	}
	for _, allowed := range []string{"- kms:DescribeKey", "- kms:GetPublicKey", "- kms:Sign"} {
		if count := strings.Count(template, allowed); count != 2 {
			t.Errorf("qualification template contains %d occurrences of %q, want 2", count, allowed)
		}
	}
	for _, forbidden := range []string{
		"kms:CreateGrant",
		"kms:Decrypt",
		"kms:GenerateDataKey",
		"kms:PutKeyPolicy",
		"kms:ScheduleKeyDeletion",
	} {
		if strings.Contains(template, forbidden) {
			t.Errorf("qualification worker policy contains forbidden action %q", forbidden)
		}
	}
}
