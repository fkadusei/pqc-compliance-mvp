package webaccess

import (
	"context"
	"time"
)

type LocalFormKind string

const (
	LocalFormLogin      LocalFormKind = "LOGIN"
	LocalFormActivation LocalFormKind = "ACTIVATION"
)

type LocalFormIntent struct {
	SchemaVersion string
	ProviderID    string
	RequestID     string
	Kind          LocalFormKind
	ReturnRouteID string
	FormToken     CorrelationDigest
	LoginBinding  CorrelationDigest
	RequestedAt   time.Time
	ExpiresAt     time.Time
}

func ValidateLocalFormIntent(intent LocalFormIntent) error {
	if intent.SchemaVersion != SchemaVersion || !tokenPattern.MatchString(intent.ProviderID) ||
		!tokenPattern.MatchString(intent.RequestID) || !tokenPattern.MatchString(intent.ReturnRouteID) ||
		(intent.Kind != LocalFormLogin && intent.Kind != LocalFormActivation) ||
		intent.FormToken.Purpose != PurposeLocalForm || ValidateCorrelationDigest(intent.FormToken) != nil ||
		intent.LoginBinding.Purpose != PurposeLoginBinding || ValidateCorrelationDigest(intent.LoginBinding) != nil ||
		!canonicalTime(intent.RequestedAt) || !canonicalTime(intent.ExpiresAt) ||
		!intent.ExpiresAt.After(intent.RequestedAt) || intent.ExpiresAt.Sub(intent.RequestedAt) > 10*time.Minute {
		return ErrInvalidContract
	}
	return nil
}

type LocalFormIntentStore interface {
	Descriptor() AdapterDescriptor
	Put(context.Context, LocalFormIntent) error
	Consume(context.Context, OpaqueValue, OpaqueValue, LocalFormKind, time.Time) (LocalFormIntent, error)
}

func SelectLocalFormIntentStore(name string, mode DeploymentMode, stores []LocalFormIntentStore) (LocalFormIntentStore, error) {
	if !tokenPattern.MatchString(name) || (mode != ModeEvaluation && mode != ModeProduction) || len(stores) == 0 || len(stores) > 32 {
		return nil, ErrInvalidContract
	}
	var selected LocalFormIntentStore
	seen := map[string]struct{}{}
	for _, store := range stores {
		if store == nil || ValidateAdapterDescriptor(store.Descriptor()) != nil {
			return nil, ErrInvalidContract
		}
		descriptor := store.Descriptor()
		if _, exists := seen[descriptor.Name]; exists {
			return nil, ErrInvalidContract
		}
		seen[descriptor.Name] = struct{}{}
		if descriptor.Name == name {
			selected = store
		}
	}
	if selected == nil || (mode == ModeProduction && selected.Descriptor().Class != ClassProduction) {
		return nil, ErrUnavailable
	}
	return selected, nil
}
