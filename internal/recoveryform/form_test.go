package recoveryform

import (
	"testing"
	"time"

	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/webaccess"
)

func validRecords(t *testing.T) (BeginRecord, CompleteRecord, time.Time) {
	t.Helper()
	now := time.Date(2026, 8, 31, 15, 0, 0, 0, time.UTC)
	_, form, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	_, binding, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	_, session, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	requestID := "recovery-request-001"
	completionID, _ := recoveryissuance.CompletionRequestID(requestID)
	begin := BeginRecord{FormToken: form, FormBinding: binding, Intent: BeginIntent{SchemaVersion: SchemaVersion,
		RequestID: requestID, OrganizationID: "org-001", SessionKey: session, ExpectedActorCredentialVersion: 1,
		ExpectedActorLifecycleVersion: 2, ExpectedActorRevocationVersion: 3, TargetAccountID: "target-001",
		ExpectedTargetLifecycleVersion: 4, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}}
	complete := CompleteRecord{FormToken: form, FormBinding: binding, Intent: CompleteIntent{SchemaVersion: SchemaVersion,
		RecoveryRequestID: requestID, CompletionRequestID: completionID, OrganizationID: "org-001", AccountID: "target-001",
		Username: "target.admin", ExpectedCredentialVersion: 5, ExpectedLifecycleVersion: 6,
		ExpectedRevocationVersion: 7, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}}
	return begin, complete, now
}

func TestRecoveryFormContractsAreStrictBoundedAndServerAuthorityOnly(t *testing.T) {
	begin, complete, now := validRecords(t)
	if ValidateBeginRecord(begin) != nil || ValidateCompleteRecord(complete) != nil ||
		ValidateBeginIntent(begin.Intent, now.Add(time.Minute)) != nil || ValidateCompleteIntent(complete.Intent, now.Add(time.Minute)) != nil {
		t.Fatal("valid recovery form authority rejected")
	}
	badBegin := []BeginRecord{begin, begin, begin, begin}
	badBegin[0].FormToken.Purpose = webaccess.PurposeSession
	badBegin[1].Intent.SessionKey.Purpose = webaccess.PurposeCSRF
	badBegin[2].Intent.ExpectedTargetLifecycleVersion = 0
	badBegin[3].Intent.ExpiresAt = now.Add(11 * time.Minute)
	for index, record := range badBegin {
		if ValidateBeginRecord(record) == nil {
			t.Fatalf("invalid begin record %d accepted", index)
		}
	}
	badComplete := []CompleteRecord{complete, complete, complete}
	badComplete[0].Intent.CompletionRequestID = "substituted"
	badComplete[1].Intent.Username = "Target.Admin"
	badComplete[2].Intent.ExpectedRevocationVersion = 0
	for index, record := range badComplete {
		if ValidateCompleteRecord(record) == nil {
			t.Fatalf("invalid completion record %d accepted", index)
		}
	}
	if ValidateCompleteIntent(complete.Intent, complete.Intent.ExpiresAt) == nil {
		t.Fatal("expired completion intent accepted")
	}
}
