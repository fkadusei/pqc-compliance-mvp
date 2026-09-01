// Package manageduserform defines the secret-free, one-use browser form
// authority used by the production managed-local ordinary-user plane.
package manageduserform

import (
	"context"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion = "1.0.0"
	MaximumTTL    = 10 * time.Minute
)

type Kind string

const (
	KindLogin      Kind = "LOGIN"
	KindActivation Kind = "ACTIVATION"
)

type Intent struct {
	SchemaVersion  string
	RequestID      string
	OrganizationID string
	Kind           Kind
	RequestedAt    time.Time
	ExpiresAt      time.Time
}

type Record struct {
	FormToken   webaccess.CorrelationDigest
	FormBinding webaccess.CorrelationDigest
	Intent      Intent
}

type Store interface {
	Descriptor() webaccess.AdapterDescriptor
	Put(context.Context, Record) error
	Consume(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, Kind, time.Time) (Intent, error)
}

func ValidateIntent(intent Intent, now time.Time) error {
	if intent.SchemaVersion != SchemaVersion || localmanaged.ValidateAccountID(intent.RequestID) != nil ||
		webaccess.ValidateOrganizationID(intent.OrganizationID) != nil ||
		(intent.Kind != KindLogin && intent.Kind != KindActivation) ||
		!canonicalTime(intent.RequestedAt) || !canonicalTime(intent.ExpiresAt) || !canonicalTime(now) ||
		intent.ExpiresAt.Before(now) || !intent.ExpiresAt.After(intent.RequestedAt) ||
		intent.ExpiresAt.Sub(intent.RequestedAt) > MaximumTTL {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func ValidateRecord(record Record) error {
	if record.FormToken.Purpose != webaccess.PurposeLocalForm ||
		webaccess.ValidateCorrelationDigest(record.FormToken) != nil ||
		record.FormBinding.Purpose != webaccess.PurposeLoginBinding ||
		webaccess.ValidateCorrelationDigest(record.FormBinding) != nil ||
		ValidateIntent(record.Intent, record.Intent.RequestedAt) != nil {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}
