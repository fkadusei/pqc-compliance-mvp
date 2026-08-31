// Package recoveryform defines bearer-free production recovery form authority
// shared by the BFF and persistence adapters.
package recoveryform

import (
	"context"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/webaccess"
)

const SchemaVersion = "1.0.0"

type BeginIntent struct {
	SchemaVersion                  string
	RequestID                      string
	OrganizationID                 string
	SessionKey                     webaccess.CorrelationDigest
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
	RequestedAt                    time.Time
	ExpiresAt                      time.Time
}

type CompleteIntent struct {
	SchemaVersion             string
	RecoveryRequestID         string
	CompletionRequestID       string
	OrganizationID            string
	AccountID                 string
	Username                  string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	ExpectedRevocationVersion uint64
	RequestedAt               time.Time
	ExpiresAt                 time.Time
}

type BeginRecord struct {
	FormToken   webaccess.CorrelationDigest
	FormBinding webaccess.CorrelationDigest
	Intent      BeginIntent
}

type CompleteRecord struct {
	FormToken   webaccess.CorrelationDigest
	FormBinding webaccess.CorrelationDigest
	Intent      CompleteIntent
}

type Authority interface {
	Descriptor() webaccess.AdapterDescriptor
	ConsumeRecoveryBegin(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, time.Time) (BeginIntent, error)
	ConsumeRecoveryComplete(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, time.Time) (CompleteIntent, error)
}

type Writer interface {
	PutRecoveryBegin(context.Context, BeginRecord) error
	PutRecoveryComplete(context.Context, CompleteRecord) error
}

func ValidateBeginIntent(intent BeginIntent, now time.Time) error {
	if intent.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(intent.OrganizationID) != nil ||
		intent.SessionKey.Purpose != webaccess.PurposeSession || webaccess.ValidateCorrelationDigest(intent.SessionKey) != nil ||
		len(intent.RequestID) > 96 || localmanaged.ValidateAccountID(intent.RequestID) != nil ||
		localmanaged.ValidateAccountID(intent.TargetAccountID) != nil || intent.ExpectedActorCredentialVersion == 0 ||
		intent.ExpectedActorLifecycleVersion == 0 || intent.ExpectedActorRevocationVersion == 0 ||
		intent.ExpectedTargetLifecycleVersion == 0 || !validTime(intent.RequestedAt, intent.ExpiresAt, now) {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func ValidateCompleteIntent(intent CompleteIntent, now time.Time) error {
	want, requestErr := recoveryissuance.CompletionRequestID(intent.RecoveryRequestID)
	username, usernameErr := localmanaged.NormalizeUsername(intent.Username)
	if intent.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(intent.OrganizationID) != nil || requestErr != nil ||
		intent.CompletionRequestID != want || localmanaged.ValidateAccountID(intent.AccountID) != nil || usernameErr != nil ||
		username != intent.Username || intent.ExpectedCredentialVersion == 0 || intent.ExpectedLifecycleVersion == 0 ||
		intent.ExpectedRevocationVersion == 0 || !validTime(intent.RequestedAt, intent.ExpiresAt, now) {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func ValidateBeginRecord(record BeginRecord) error {
	if record.FormToken.Purpose != webaccess.PurposeLocalForm || webaccess.ValidateCorrelationDigest(record.FormToken) != nil ||
		record.FormBinding.Purpose != webaccess.PurposeLoginBinding || webaccess.ValidateCorrelationDigest(record.FormBinding) != nil ||
		ValidateBeginIntent(record.Intent, record.Intent.RequestedAt) != nil {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func ValidateCompleteRecord(record CompleteRecord) error {
	if record.FormToken.Purpose != webaccess.PurposeLocalForm || webaccess.ValidateCorrelationDigest(record.FormToken) != nil ||
		record.FormBinding.Purpose != webaccess.PurposeLoginBinding || webaccess.ValidateCorrelationDigest(record.FormBinding) != nil ||
		ValidateCompleteIntent(record.Intent, record.Intent.RequestedAt) != nil {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func validTime(requestedAt, expiresAt, now time.Time) bool {
	return !requestedAt.IsZero() && requestedAt.Location() == time.UTC && !expiresAt.IsZero() && expiresAt.Location() == time.UTC &&
		expiresAt.After(requestedAt) && expiresAt.Sub(requestedAt) <= 10*time.Minute && !now.Before(requestedAt) && now.Before(expiresAt)
}
