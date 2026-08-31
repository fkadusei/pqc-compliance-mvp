package webbff

import (
	"context"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/recoveryform"
	"github.com/example/pqcscan/internal/webaccess"
)

type recordingRecoveryFormWriter struct {
	begin    recoveryform.BeginRecord
	complete recoveryform.CompleteRecord
}

func (writer *recordingRecoveryFormWriter) PutRecoveryBegin(_ context.Context, record recoveryform.BeginRecord) error {
	writer.begin = record
	return nil
}
func (writer *recordingRecoveryFormWriter) PutRecoveryComplete(_ context.Context, record recoveryform.CompleteRecord) error {
	writer.complete = record
	return nil
}

func TestProductionRecoveryFormIssuerCreatesOnlyServerBoundAuthority(t *testing.T) {
	now := time.Date(2026, 8, 31, 17, 0, 0, 0, time.UTC)
	writer := &recordingRecoveryFormWriter{}
	issuer, err := NewProductionRecoveryFormIssuer("org-001", 5*time.Minute, writer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	_, session, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	begin, err := issuer.IssueBegin(t.Context(), RecoveryBeginFormAuthority{OrganizationID: "org-001", SessionKey: session,
		ExpectedActorCredentialVersion: 1, ExpectedActorLifecycleVersion: 2, ExpectedActorRevocationVersion: 3,
		TargetAccountID: "target-001", ExpectedTargetLifecycleVersion: 4})
	if err != nil || begin.FormToken.Reveal() == "" || begin.FormBinding.Reveal() == "" || writer.begin.Intent.TargetAccountID != "target-001" ||
		writer.begin.Intent.RequestID == "" || recoveryform.ValidateBeginRecord(writer.begin) != nil {
		t.Fatalf("begin=%+v record=%+v error=%v", begin, writer.begin, err)
	}
	complete, err := issuer.IssueComplete(t.Context(), RecoveryCompleteFormAuthority{RecoveryRequestID: writer.begin.Intent.RequestID,
		OrganizationID: "org-001", AccountID: "target-001", Username: "target.admin",
		ExpectedCredentialVersion: 5, ExpectedLifecycleVersion: 6, ExpectedRevocationVersion: 7})
	if err != nil || complete.FormToken.Reveal() == "" || complete.FormBinding.Reveal() == "" ||
		writer.complete.Intent.AccountID != "target-001" || recoveryform.ValidateCompleteRecord(writer.complete) != nil {
		t.Fatalf("complete=%+v record=%+v error=%v", complete, writer.complete, err)
	}
	if _, err := issuer.IssueBegin(t.Context(), RecoveryBeginFormAuthority{OrganizationID: "other-org", SessionKey: session,
		ExpectedActorCredentialVersion: 1, ExpectedActorLifecycleVersion: 2, ExpectedActorRevocationVersion: 3,
		TargetAccountID: "target-001", ExpectedTargetLifecycleVersion: 4}); err == nil {
		t.Fatal("cross-tenant form authority accepted")
	}
}
