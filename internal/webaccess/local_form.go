package webaccess

import (
	"context"
	"regexp"
	"time"
)

var localFormDigestPattern = regexp.MustCompile(`^sha3-384:[0-9a-f]{96}$`)

type LocalFormKind string

const (
	LocalFormLogin                LocalFormKind = "LOGIN"
	LocalFormActivation           LocalFormKind = "ACTIVATION"
	LocalFormPasswordChange       LocalFormKind = "PASSWORD_CHANGE"
	LocalFormRecovery             LocalFormKind = "RECOVERY"
	LocalFormAdministratorAdd     LocalFormKind = "ADMINISTRATOR_ADD"
	LocalFormAdministratorDisable LocalFormKind = "ADMINISTRATOR_DISABLE"
	LocalFormAdministratorRemove  LocalFormKind = "ADMINISTRATOR_REMOVE"
)

type LocalFormIntent struct {
	SchemaVersion                  string
	ProviderID                     string
	RequestID                      string
	Kind                           LocalFormKind
	ReturnRouteID                  string
	FormToken                      CorrelationDigest
	LoginBinding                   CorrelationDigest
	SessionKey                     *CorrelationDigest
	ExpectedCredentialVersion      uint64
	ExpectedLifecycleVersion       uint64
	ExpectedProviderVersion        uint64
	ExpectedBindingVersion         uint64
	ExpectedConfigurationDigest    string
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
	RequestedAt                    time.Time
	ExpiresAt                      time.Time
}

func (intent LocalFormIntent) DefensiveCopy() LocalFormIntent {
	copyIntent := intent
	if intent.SessionKey != nil {
		value := *intent.SessionKey
		copyIntent.SessionKey = &value
	}
	return copyIntent
}

func ValidateLocalFormIntent(intent LocalFormIntent) error {
	sessionBound := intent.Kind == LocalFormPasswordChange || intent.Kind == LocalFormAdministratorAdd ||
		intent.Kind == LocalFormAdministratorDisable || intent.Kind == LocalFormAdministratorRemove
	targetBound := intent.Kind == LocalFormAdministratorDisable || intent.Kind == LocalFormAdministratorRemove
	routeBound := intent.ExpectedProviderVersion != 0 || intent.ExpectedBindingVersion != 0 || intent.ExpectedConfigurationDigest != ""
	if intent.SchemaVersion != SchemaVersion || !tokenPattern.MatchString(intent.ProviderID) ||
		!tokenPattern.MatchString(intent.RequestID) || !tokenPattern.MatchString(intent.ReturnRouteID) ||
		!validLocalFormKind(intent.Kind) ||
		intent.FormToken.Purpose != PurposeLocalForm || ValidateCorrelationDigest(intent.FormToken) != nil ||
		intent.LoginBinding.Purpose != PurposeLoginBinding || ValidateCorrelationDigest(intent.LoginBinding) != nil ||
		(sessionBound && (intent.SessionKey == nil || intent.SessionKey.Purpose != PurposeSession ||
			ValidateCorrelationDigest(*intent.SessionKey) != nil || intent.ExpectedCredentialVersion == 0 || intent.ExpectedLifecycleVersion == 0)) ||
		(!sessionBound && (intent.SessionKey != nil || intent.ExpectedCredentialVersion != 0 || intent.ExpectedLifecycleVersion != 0)) ||
		(routeBound && (intent.Kind != LocalFormLogin || intent.ExpectedProviderVersion == 0 || intent.ExpectedBindingVersion == 0 ||
			!localFormDigestPattern.MatchString(intent.ExpectedConfigurationDigest))) ||
		(!routeBound && (intent.ExpectedProviderVersion != 0 || intent.ExpectedBindingVersion != 0 || intent.ExpectedConfigurationDigest != "")) ||
		(targetBound && (intent.TargetAccountID == "" || intent.ExpectedTargetLifecycleVersion == 0)) ||
		(!targetBound && (intent.TargetAccountID != "" || intent.ExpectedTargetLifecycleVersion != 0)) ||
		!canonicalTime(intent.RequestedAt) || !canonicalTime(intent.ExpiresAt) ||
		!intent.ExpiresAt.After(intent.RequestedAt) || intent.ExpiresAt.Sub(intent.RequestedAt) > 10*time.Minute {
		return ErrInvalidContract
	}
	return nil
}

func validLocalFormKind(kind LocalFormKind) bool {
	switch kind {
	case LocalFormLogin, LocalFormActivation, LocalFormPasswordChange, LocalFormRecovery,
		LocalFormAdministratorAdd, LocalFormAdministratorDisable, LocalFormAdministratorRemove:
		return true
	default:
		return false
	}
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
