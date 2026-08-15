package awsaccountbaseline

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestAccountBaselineTemplateGuardrails(t *testing.T) {
	contents, err := os.ReadFile("cloudformation.yaml")
	if err != nil {
		t.Fatalf("read account baseline template: %v", err)
	}
	template := string(contents)

	required := []string{
		"Default: 20",
		"NotificationType: ACTUAL",
		"NotificationType: FORECASTED",
		"Threshold: 50",
		"Threshold: 80",
		"Threshold: 100",
		"ThresholdType: PERCENTAGE",
		"EnableLogFileValidation: true",
		"IncludeGlobalServiceEvents: true",
		"IsLogging: true",
		"IsMultiRegionTrail: true",
		"IncludeManagementEvents: true",
		"ReadWriteType: All",
		"DeletionPolicy: Retain",
		"UpdateReplacePolicy: Retain",
		"SSEAlgorithm: AES256",
		"BlockPublicAcls: true",
		"BlockPublicPolicy: true",
		"IgnorePublicAcls: true",
		"RestrictPublicBuckets: true",
		"Status: Enabled",
		"aws:SecureTransport: false",
		"aws:SourceArn:",
		"s3:x-amz-acl: bucket-owner-full-control",
	}
	for _, value := range required {
		if !strings.Contains(template, value) {
			t.Errorf("account baseline template is missing required guardrail %q", value)
		}
	}

	if count := strings.Count(template, "NotificationType: ACTUAL"); count != 2 {
		t.Errorf("template contains %d actual notifications, want 2", count)
	}
	if count := strings.Count(template, "NotificationType: FORECASTED"); count != 1 {
		t.Errorf("template contains %d forecast notifications, want 1", count)
	}
	if count := strings.Count(template, "Type: AWS::CloudTrail::Trail"); count != 1 {
		t.Errorf("template contains %d CloudTrail trails, want 1", count)
	}
	if count := strings.Count(template, "Type: AWS::Budgets::Budget"); count != 1 {
		t.Errorf("template contains %d budgets, want 1", count)
	}

	for _, forbidden := range []string{
		"AWS::IAM::AccessKey",
		"AWS::IAM::User",
		"AWS::SecurityHub::Hub",
		"AWS::GuardDuty::Detector",
		"AWS::InspectorV2",
		"AWS::Macie::Session",
		"AWS::KMS::Key",
		"AdministratorAccess",
		"SecretAccessKey",
	} {
		if strings.Contains(template, forbidden) {
			t.Errorf("account baseline template contains forbidden value %q", forbidden)
		}
	}
	if regexp.MustCompile(`\b[0-9]{12}\b`).MatchString(template) {
		t.Error("account baseline template must not contain a literal AWS account ID")
	}
	if regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`).MatchString(template) {
		t.Error("account baseline template must not contain a literal email address")
	}
}

func TestCloudFormationGuardPolicyIsVersioned(t *testing.T) {
	contents, err := os.ReadFile("account-baseline.guard")
	if err != nil {
		t.Fatalf("read account baseline Guard policy: %v", err)
	}
	policy := string(contents)

	requiredRules := []string{
		"rule account_baseline_resources_present",
		"rule monthly_budget_is_cost_bounded",
		"rule budget_has_actual_and_forecast_notifications",
		"rule cloudtrail_is_multi_region_and_validated",
		"rule cloudtrail_bucket_is_private_encrypted_and_retained",
		"rule cloudtrail_bucket_policy_is_tls_only_and_source_bound",
		"rule baseline_does_not_create_standing_credentials_or_paid_security_services",
	}
	for _, rule := range requiredRules {
		if !strings.Contains(policy, rule) {
			t.Errorf("account baseline Guard policy is missing %q", rule)
		}
	}
}
