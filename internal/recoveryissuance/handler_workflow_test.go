package recoveryissuance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

type workflowAuthorityStore struct{ request BeginRequest }

func (store *workflowAuthorityStore) PutRecoveryAuthority(_ context.Context, request BeginRequest) error {
	if store.request.RequestID != "" && store.request != request {
		return webaccess.ErrConflict
	}
	store.request = request
	return nil
}
func (store *workflowAuthorityStore) ResolveRecoveryAuthority(context.Context, string) (BeginRequest, error) {
	return store.request, nil
}

type workflowIssuanceSource struct{ ledger *fakeLedger }

func (source workflowIssuanceSource) GetRecoveryIssuance(context.Context, string, string) (Record, error) {
	return source.ledger.current, nil
}

type workflowCompletionProvider struct {
	request localmanaged.RecoveryCompletionRequest
	err     error
}

func (provider *workflowCompletionProvider) CompleteRecovery(_ context.Context, request localmanaged.RecoveryCompletionRequest) (localmanaged.LifecycleResult, error) {
	provider.request = request
	if provider.err != nil {
		return localmanaged.LifecycleResult{}, provider.err
	}
	return localmanaged.LifecycleResult{Principal: localmanaged.Principal{OrganizationID: request.OrganizationID,
		AccountID: request.AccountID, Username: request.Username, ApplicationSubject: "recovered-subject",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: request.ExpectedRevocationVersion + 1,
		CredentialVersion: request.ExpectedCredentialVersion + 1, LifecycleVersion: request.ExpectedLifecycleVersion + 1,
		State: localmanaged.AccountActive}}, nil
}

func workflowBeginRequest(now time.Time) BeginRequest {
	return BeginRequest{SchemaVersion: SchemaVersion, RequestID: "recovery-request-001", OrganizationID: "org-001",
		ActorAccountID: "actor-001", ActorSubject: "actor-subject", ExpectedActorCredentialVersion: 3,
		ExpectedActorLifecycleVersion: 4, ExpectedActorRevocationVersion: 5, TargetAccountID: "target-001",
		ExpectedTargetLifecycleVersion: 6, RequestedAt: now}
}

func TestHandlerWorkflowBeginsCompletesAndClosesPrivateHandoff(t *testing.T) {
	now := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	ledger, handoff, activator := &fakeLedger{}, &fakeHandoff{}, &fakeActivator{}
	coordinator, _ := NewCoordinator(ledger, handoff, activator)
	authorities := &workflowAuthorityStore{}
	provider := &workflowCompletionProvider{}
	workflow, err := NewHandlerWorkflow(coordinator, authorities, workflowIssuanceSource{ledger}, provider)
	if err != nil {
		t.Fatal(err)
	}
	begin := workflowBeginRequest(now)
	if err = workflow.Begin(t.Context(), begin); err != nil {
		t.Fatal(err)
	}
	if authorities.request != begin || ledger.current.State != RecoveryActivated || !handoff.exists {
		t.Fatalf("authority=%+v record=%+v handoff=%v", authorities.request, ledger.current, handoff.exists)
	}
	recovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	password, _ := localmanaged.NewPassword([]byte("recovered production password 2026"))
	defer password.Destroy()
	completionID, _ := CompletionRequestID(begin.RequestID)
	complete := CompleteRequest{SchemaVersion: SchemaVersion, RecoveryRequestID: begin.RequestID, CompletionRequestID: completionID,
		OrganizationID: begin.OrganizationID, AccountID: begin.TargetAccountID, Username: "target.admin",
		ExpectedCredentialVersion: 7, ExpectedLifecycleVersion: 8, ExpectedRevocationVersion: 9,
		Recovery: recovery, NewPassword: password, RequestedAt: now.Add(time.Minute)}
	if err = workflow.Complete(t.Context(), complete); err != nil {
		t.Fatal(err)
	}
	if provider.request.RequestID != completionID || ledger.current.State != Closed || ledger.current.Outcome != OutcomeSuccess || handoff.exists {
		t.Fatalf("provider=%+v record=%+v handoff=%v", provider.request, ledger.current, handoff.exists)
	}
}

func TestHandlerWorkflowFailsClosedBeforeRetrievalClosure(t *testing.T) {
	now := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	ledger, handoff, activator := &fakeLedger{}, &fakeHandoff{}, &fakeActivator{}
	coordinator, _ := NewCoordinator(ledger, handoff, activator)
	provider := &workflowCompletionProvider{err: errors.New("provider secret detail")}
	workflow, _ := NewHandlerWorkflow(coordinator, &workflowAuthorityStore{}, workflowIssuanceSource{ledger}, provider)
	begin := workflowBeginRequest(now)
	if err := workflow.Begin(t.Context(), begin); err != nil {
		t.Fatal(err)
	}
	recovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	password, _ := localmanaged.NewPassword([]byte("recovered production password 2026"))
	defer password.Destroy()
	completionID, _ := CompletionRequestID(begin.RequestID)
	err := workflow.Complete(t.Context(), CompleteRequest{SchemaVersion: SchemaVersion, RecoveryRequestID: begin.RequestID,
		CompletionRequestID: completionID, OrganizationID: begin.OrganizationID, AccountID: begin.TargetAccountID,
		Username: "target.admin", ExpectedCredentialVersion: 7, ExpectedLifecycleVersion: 8,
		ExpectedRevocationVersion: 9, Recovery: recovery, NewPassword: password, RequestedAt: now.Add(time.Minute)})
	if err == nil || err.Error() == provider.err.Error() || ledger.current.State != RecoveryActivated || !handoff.exists {
		t.Fatalf("error=%v record=%+v handoff=%v", err, ledger.current, handoff.exists)
	}
}

func TestHandlerWorkflowRejectsSubstitutedAuthority(t *testing.T) {
	now := time.Date(2026, 8, 31, 12, 0, 0, 0, time.UTC)
	begin := workflowBeginRequest(now)
	invalid := []BeginRequest{begin, begin, begin}
	invalid[0].ActorAccountID = begin.TargetAccountID
	invalid[1].ExpectedTargetLifecycleVersion = 0
	invalid[2].RequestedAt = now.In(time.FixedZone("substituted", 3600))
	for index, request := range invalid {
		if ValidateBeginRequest(request) == nil {
			t.Fatalf("invalid begin request %d accepted", index)
		}
	}
	if value, err := CompletionRequestID(string(make([]byte, maximumHandlerRequestIDBytes+1))); err == nil || value != "" {
		t.Fatal("oversized recovery identity accepted")
	}
	ledger, handoff, activator := &fakeLedger{}, &fakeHandoff{}, &fakeActivator{}
	coordinator, _ := NewCoordinator(ledger, handoff, activator)
	provider := &workflowCompletionProvider{}
	workflow, _ := NewHandlerWorkflow(coordinator, &workflowAuthorityStore{}, workflowIssuanceSource{ledger}, provider)
	if err := workflow.Begin(t.Context(), begin); err != nil {
		t.Fatal(err)
	}
	recovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	password, _ := localmanaged.NewPassword([]byte("recovered production password 2026"))
	defer password.Destroy()
	completionID, _ := CompletionRequestID(begin.RequestID)
	err := workflow.Complete(t.Context(), CompleteRequest{SchemaVersion: SchemaVersion, RecoveryRequestID: begin.RequestID,
		CompletionRequestID: completionID, OrganizationID: begin.OrganizationID, AccountID: "substituted-account",
		Username: "target.admin", ExpectedCredentialVersion: 7, ExpectedLifecycleVersion: 8,
		ExpectedRevocationVersion: 9, Recovery: recovery, NewPassword: password, RequestedAt: now.Add(time.Minute)})
	if err == nil || provider.request.RequestID != "" || ledger.current.State != RecoveryActivated {
		t.Fatalf("substituted completion reached provider: request=%+v state=%s error=%v", provider.request, ledger.current.State, err)
	}
}
