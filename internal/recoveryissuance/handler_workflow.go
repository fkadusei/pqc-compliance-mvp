package recoveryissuance

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

const maximumHandlerRequestIDBytes = 96

type BeginRequest struct {
	SchemaVersion                  string
	RequestID                      string
	OrganizationID                 string
	ActorAccountID                 string
	ActorSubject                   string
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
	RequestedAt                    time.Time
}

func ValidateBeginRequest(request BeginRequest) error {
	if request.SchemaVersion != SchemaVersion || len(request.RequestID) > maximumHandlerRequestIDBytes ||
		localmanaged.ValidateAccountID(request.RequestID) != nil || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		localmanaged.ValidateAccountID(request.ActorAccountID) != nil || localmanaged.ValidateAccountID(request.TargetAccountID) != nil ||
		request.ActorAccountID == request.TargetAccountID || request.ExpectedActorCredentialVersion == 0 ||
		request.ExpectedActorLifecycleVersion == 0 || request.ExpectedActorRevocationVersion == 0 ||
		request.ExpectedTargetLifecycleVersion == 0 || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return errors.New("recovery handler workflow: invalid begin authority")
	}
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID,
		Subject: request.ActorSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
		RevocationVersion: request.ExpectedActorRevocationVersion})
}

func (request BeginRequest) provision(digest webaccess.CorrelationDigest, expires time.Time) (localmanaged.RecoveryProvisionRequest, error) {
	value := localmanaged.RecoveryProvisionRequest{SchemaVersion: localmanaged.SchemaVersion, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, ActorAccountID: request.ActorAccountID, ActorSubject: request.ActorSubject,
		ExpectedActorCredentialVersion: request.ExpectedActorCredentialVersion,
		ExpectedActorLifecycleVersion:  request.ExpectedActorLifecycleVersion,
		ExpectedActorRevocationVersion: request.ExpectedActorRevocationVersion, TargetAccountID: request.TargetAccountID,
		ExpectedTargetLifecycleVersion: request.ExpectedTargetLifecycleVersion, RecoveryDigest: digest,
		RecoveryExpiresAt: expires, RequestedAt: request.RequestedAt}
	if ValidateBeginRequest(request) != nil || localmanaged.ValidateRecoveryProvisionRequest(value) != nil {
		return localmanaged.RecoveryProvisionRequest{}, errors.New("recovery handler workflow: invalid provision authority")
	}
	return value, nil
}

type CompleteRequest struct {
	SchemaVersion             string
	RecoveryRequestID         string
	CompletionRequestID       string
	OrganizationID            string
	AccountID                 string
	Username                  string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	ExpectedRevocationVersion uint64
	Recovery                  webaccess.OpaqueValue  `json:"-"`
	NewPassword               *localmanaged.Password `json:"-"`
	RequestedAt               time.Time
}

func CompletionRequestID(recoveryRequestID string) (string, error) {
	if len(recoveryRequestID) > maximumHandlerRequestIDBytes || localmanaged.ValidateAccountID(recoveryRequestID) != nil {
		return "", errors.New("recovery handler workflow: invalid request identity")
	}
	return "complete:" + recoveryRequestID, nil
}

func ValidateCompleteRequest(request CompleteRequest) error {
	want, err := CompletionRequestID(request.RecoveryRequestID)
	username, usernameErr := localmanaged.NormalizeUsername(request.Username)
	if request.SchemaVersion != SchemaVersion || err != nil || request.CompletionRequestID != want ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || localmanaged.ValidateAccountID(request.AccountID) != nil ||
		usernameErr != nil || username != request.Username || request.ExpectedCredentialVersion == 0 ||
		request.ExpectedLifecycleVersion == 0 || request.ExpectedRevocationVersion == 0 || request.Recovery.Reveal() == "" ||
		request.NewPassword == nil || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return errors.New("recovery handler workflow: invalid completion authority")
	}
	return nil
}

type AuthorityStore interface {
	PutRecoveryAuthority(context.Context, BeginRequest) error
	RecoveryAuthoritySource
}

type IssuanceSource interface {
	GetRecoveryIssuance(context.Context, string, string) (Record, error)
}

type CompletionProvider interface {
	CompleteRecovery(context.Context, localmanaged.RecoveryCompletionRequest) (localmanaged.LifecycleResult, error)
}

type HandlerWorkflow struct {
	coordinator *Coordinator
	authorities AuthorityStore
	issuances   IssuanceSource
	provider    CompletionProvider
}

func NewHandlerWorkflow(coordinator *Coordinator, authorities AuthorityStore, issuances IssuanceSource, provider CompletionProvider) (*HandlerWorkflow, error) {
	if coordinator == nil || authorities == nil || issuances == nil || provider == nil {
		return nil, errors.New("recovery handler workflow: dependencies are required")
	}
	return &HandlerWorkflow{coordinator: coordinator, authorities: authorities, issuances: issuances, provider: provider}, nil
}

func (workflow *HandlerWorkflow) Begin(ctx context.Context, request BeginRequest) error {
	if workflow == nil || ValidateBeginRequest(request) != nil {
		return errors.New("recovery handler workflow: invalid begin request")
	}
	if err := workflow.authorities.PutRecoveryAuthority(ctx, request); err != nil {
		return err
	}
	record := Record{SchemaVersion: SchemaVersion, OrganizationID: request.OrganizationID, RequestID: request.RequestID,
		AccountID: request.TargetAccountID, State: Authorized, Version: 1}
	return workflow.coordinator.Start(ctx, record, request.RequestedAt.Add(localmanaged.RecoveryTTL), request.RequestedAt)
}

func (workflow *HandlerWorkflow) Complete(ctx context.Context, request CompleteRequest) error {
	if workflow == nil || ValidateCompleteRequest(request) != nil {
		return errors.New("recovery handler workflow: invalid completion request")
	}
	record, err := workflow.issuances.GetRecoveryIssuance(ctx, request.OrganizationID, request.RecoveryRequestID)
	if err != nil || record.OrganizationID != request.OrganizationID || record.RequestID != request.RecoveryRequestID ||
		record.AccountID != request.AccountID || record.State != RecoveryActivated {
		return errors.New("recovery handler workflow: recovery is unavailable")
	}
	result, err := workflow.provider.CompleteRecovery(ctx, localmanaged.RecoveryCompletionRequest{SchemaVersion: localmanaged.SchemaVersion,
		RequestID: request.CompletionRequestID, OrganizationID: request.OrganizationID, AccountID: request.AccountID,
		Username: strings.ToLower(request.Username), ExpectedCredentialVersion: request.ExpectedCredentialVersion,
		ExpectedLifecycleVersion: request.ExpectedLifecycleVersion, ExpectedRevocationVersion: request.ExpectedRevocationVersion,
		Recovery: request.Recovery, NewPassword: request.NewPassword, RequestedAt: request.RequestedAt})
	if err != nil || localmanaged.ValidatePrincipal(result.Principal) != nil || result.Principal.OrganizationID != request.OrganizationID ||
		result.Principal.AccountID != request.AccountID || result.Principal.Username != request.Username ||
		(result.Principal.State != localmanaged.AccountActive && result.Principal.State != localmanaged.AccountDisabled) {
		return errors.New("recovery handler workflow: recovery is unavailable")
	}
	return workflow.coordinator.MarkRetrieved(ctx, record, request.RequestedAt)
}
