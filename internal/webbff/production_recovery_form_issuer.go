package webbff

import (
	"context"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryform"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/webaccess"
)

type RecoveryBeginFormAuthority struct {
	OrganizationID                 string
	SessionKey                     webaccess.CorrelationDigest
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
}

type RecoveryCompleteFormAuthority struct {
	RecoveryRequestID         string
	OrganizationID            string
	AccountID                 string
	Username                  string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	ExpectedRevocationVersion uint64
}

type RecoveryFormPresentation struct {
	Action      string
	FormToken   webaccess.OpaqueValue
	FormBinding webaccess.OpaqueValue
	ExpiresAt   time.Time
}

type ProductionRecoveryFormIssuer struct {
	organizationID string
	ttl            time.Duration
	writer         recoveryform.Writer
	now            func() time.Time
}

func NewProductionRecoveryFormIssuer(organizationID string, ttl time.Duration, writer recoveryform.Writer, now func() time.Time) (*ProductionRecoveryFormIssuer, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil || ttl < time.Minute || ttl > 10*time.Minute || writer == nil || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &ProductionRecoveryFormIssuer{organizationID: organizationID, ttl: ttl, writer: writer, now: now}, nil
}

func (issuer *ProductionRecoveryFormIssuer) IssueBegin(ctx context.Context, authority RecoveryBeginFormAuthority) (RecoveryFormPresentation, error) {
	if issuer == nil || authority.OrganizationID != issuer.organizationID || authority.SessionKey.Purpose != webaccess.PurposeSession ||
		webaccess.ValidateCorrelationDigest(authority.SessionKey) != nil || authority.ExpectedActorCredentialVersion == 0 ||
		authority.ExpectedActorLifecycleVersion == 0 || authority.ExpectedActorRevocationVersion == 0 ||
		localmanaged.ValidateAccountID(authority.TargetAccountID) != nil || authority.ExpectedTargetLifecycleVersion == 0 {
		return RecoveryFormPresentation{}, webaccess.ErrInvalidContract
	}
	form, formDigest, binding, bindingDigest, now, err := issuer.values()
	if err != nil {
		return RecoveryFormPresentation{}, err
	}
	requestID := "recovery:" + formDigest.Value[:32]
	intent := recoveryform.BeginIntent{SchemaVersion: recoveryform.SchemaVersion, RequestID: requestID,
		OrganizationID: issuer.organizationID, SessionKey: authority.SessionKey,
		ExpectedActorCredentialVersion: authority.ExpectedActorCredentialVersion,
		ExpectedActorLifecycleVersion:  authority.ExpectedActorLifecycleVersion,
		ExpectedActorRevocationVersion: authority.ExpectedActorRevocationVersion, TargetAccountID: authority.TargetAccountID,
		ExpectedTargetLifecycleVersion: authority.ExpectedTargetLifecycleVersion, RequestedAt: now, ExpiresAt: now.Add(issuer.ttl)}
	if err := issuer.writer.PutRecoveryBegin(ctx, recoveryform.BeginRecord{FormToken: formDigest, FormBinding: bindingDigest, Intent: intent}); err != nil {
		return RecoveryFormPresentation{}, webaccess.ErrUnavailable
	}
	return RecoveryFormPresentation{Action: "/admin/local-managed/recovery/begin", FormToken: form,
		FormBinding: binding, ExpiresAt: intent.ExpiresAt}, nil
}

func (issuer *ProductionRecoveryFormIssuer) IssueComplete(ctx context.Context, authority RecoveryCompleteFormAuthority) (RecoveryFormPresentation, error) {
	completionID, requestErr := recoveryissuance.CompletionRequestID(authority.RecoveryRequestID)
	username, usernameErr := localmanaged.NormalizeUsername(authority.Username)
	if issuer == nil || authority.OrganizationID != issuer.organizationID || requestErr != nil ||
		localmanaged.ValidateAccountID(authority.AccountID) != nil || usernameErr != nil || username != authority.Username ||
		authority.ExpectedCredentialVersion == 0 || authority.ExpectedLifecycleVersion == 0 || authority.ExpectedRevocationVersion == 0 {
		return RecoveryFormPresentation{}, webaccess.ErrInvalidContract
	}
	form, formDigest, binding, bindingDigest, now, err := issuer.values()
	if err != nil {
		return RecoveryFormPresentation{}, err
	}
	intent := recoveryform.CompleteIntent{SchemaVersion: recoveryform.SchemaVersion,
		RecoveryRequestID: authority.RecoveryRequestID, CompletionRequestID: completionID, OrganizationID: issuer.organizationID,
		AccountID: authority.AccountID, Username: authority.Username, ExpectedCredentialVersion: authority.ExpectedCredentialVersion,
		ExpectedLifecycleVersion: authority.ExpectedLifecycleVersion, ExpectedRevocationVersion: authority.ExpectedRevocationVersion,
		RequestedAt: now, ExpiresAt: now.Add(issuer.ttl)}
	if err := issuer.writer.PutRecoveryComplete(ctx, recoveryform.CompleteRecord{FormToken: formDigest, FormBinding: bindingDigest, Intent: intent}); err != nil {
		return RecoveryFormPresentation{}, webaccess.ErrUnavailable
	}
	return RecoveryFormPresentation{Action: "/auth/local-managed/recovery/complete", FormToken: form,
		FormBinding: binding, ExpiresAt: intent.ExpiresAt}, nil
}

func (issuer *ProductionRecoveryFormIssuer) values() (webaccess.OpaqueValue, webaccess.CorrelationDigest,
	webaccess.OpaqueValue, webaccess.CorrelationDigest, time.Time, error) {
	form, formDigest, formErr := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	binding, bindingDigest, bindingErr := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	now := issuer.now().UTC().Truncate(time.Microsecond)
	if formErr != nil || bindingErr != nil || now.IsZero() {
		return webaccess.OpaqueValue{}, webaccess.CorrelationDigest{}, webaccess.OpaqueValue{}, webaccess.CorrelationDigest{}, time.Time{}, errors.New("production recovery form issuer: unavailable")
	}
	return form, formDigest, binding, bindingDigest, now, nil
}
