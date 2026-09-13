package providermanagement

import (
	"testing"
	"time"
)

func TestProviderIngressContractIsClosed(t *testing.T) {
	for _, operation := range []IngressOperation{IngressProviderRead, IngressProviderMutation,
		IngressProviderTestStart, IngressProviderTestSave, IngressDirectoryTest, IngressPolicyRead, IngressPolicyMutation} {
		if ValidateIngressOperation(operation) != nil {
			t.Fatalf("valid operation rejected: %s", operation)
		}
	}
	if ValidateIngressOperation("ARBITRARY") == nil {
		t.Fatal("unknown provider ingress operation accepted")
	}
	for _, decision := range []IngressDecision{{Allowed: true}, {RetryAfter: time.Second}, {RetryAfter: time.Minute}} {
		if ValidateIngressDecision(decision) != nil {
			t.Fatalf("valid decision rejected: %+v", decision)
		}
	}
	for _, decision := range []IngressDecision{{Allowed: true, RetryAfter: time.Second}, {}, {RetryAfter: time.Millisecond}, {RetryAfter: 61 * time.Second}} {
		if ValidateIngressDecision(decision) == nil {
			t.Fatalf("invalid decision accepted: %+v", decision)
		}
	}
}

func TestProviderRetentionContractIsBoundedAndReplayComparable(t *testing.T) {
	executed := time.Date(2026, 9, 13, 12, 0, 0, 0, time.UTC)
	request := RetentionRequest{SchemaVersion: SchemaVersion, RequestID: "retention-001", OrganizationID: "org-001",
		OperationalRetentionDays: 30, ProposalRetentionDays: 400, BatchLimit: 1000}
	result := RetentionResult{SchemaVersion: SchemaVersion, RequestID: request.RequestID, OrganizationID: request.OrganizationID,
		OperationalRetentionDays: request.OperationalRetentionDays, ProposalRetentionDays: request.ProposalRetentionDays,
		BatchLimit: request.BatchLimit, OperationalCutoff: executed.Add(-30 * 24 * time.Hour),
		ProposalCutoff: executed.Add(-400 * 24 * time.Hour), BrowserIntentsRemoved: 1000,
		FederatedAttemptsRemoved: 3, DirectoryAttemptsRemoved: 2, PolicyProposalsRemoved: 1, ExecutedAt: executed}
	if ValidateRetentionRequest(request) != nil || ValidateRetentionResult(result, request) != nil {
		t.Fatal("valid retention contract rejected")
	}
	for _, alter := range []func(*RetentionRequest){
		func(value *RetentionRequest) { value.OperationalRetentionDays = 0 },
		func(value *RetentionRequest) { value.ProposalRetentionDays = 29 },
		func(value *RetentionRequest) { value.BatchLimit = 0 },
		func(value *RetentionRequest) { value.RequestID = "../unsafe" },
	} {
		changed := request
		alter(&changed)
		if ValidateRetentionRequest(changed) == nil {
			t.Fatalf("invalid retention request accepted: %+v", changed)
		}
	}
	changed := request
	changed.BatchLimit = 999
	if ValidateRetentionResult(result, changed) == nil {
		t.Fatal("changed retention replay accepted")
	}
}
