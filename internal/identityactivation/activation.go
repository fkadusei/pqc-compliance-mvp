// Package identityactivation defines one-use installer bootstrap authority and
// the atomic transition from proven staged managed-local identity to active
// production administration. It contains no browser listener or route.
package identityactivation

import (
	"errors"
	"regexp"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion       = "1.0.0"
	MaximumBootstrapTTL = 30 * time.Minute
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	accountIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

	ErrInvalidContract = errors.New("identity activation: invalid contract")
	ErrConflict        = errors.New("identity activation: conflict")
	ErrUnavailable     = errors.New("identity activation: unavailable")
)

type BootstrapState string

const (
	BootstrapActive   BootstrapState = "ACTIVE"
	BootstrapConsumed BootstrapState = "CONSUMED"
)

type BootstrapAuthority struct {
	SchemaVersion  string
	OrganizationID string
	BootstrapID    string
	ActorID        string
	State          BootstrapState
	Version        uint64
	ExpiresAt      time.Time
	ConsumedAt     *time.Time
	CreatedAt      time.Time
}

func ValidateBootstrapAuthority(authority BootstrapAuthority) error {
	if authority.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(authority.OrganizationID) != nil ||
		!identifierPattern.MatchString(authority.BootstrapID) || !identifierPattern.MatchString(authority.ActorID) ||
		authority.Version == 0 || !canonicalTime(authority.ExpiresAt) || !canonicalTime(authority.CreatedAt) ||
		!authority.ExpiresAt.After(authority.CreatedAt) || authority.ExpiresAt.Sub(authority.CreatedAt) > MaximumBootstrapTTL {
		return ErrInvalidContract
	}
	switch authority.State {
	case BootstrapActive:
		if authority.ConsumedAt != nil {
			return ErrInvalidContract
		}
	case BootstrapConsumed:
		if authority.ConsumedAt == nil || !canonicalTime(*authority.ConsumedAt) || authority.ConsumedAt.Before(authority.CreatedAt) ||
			authority.ConsumedAt.After(authority.ExpiresAt) {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

type ProvisionRequest struct {
	SchemaVersion  string
	RequestID      string
	OrganizationID string
	BootstrapID    string
	ActorID        string
	Capability     webaccess.CorrelationDigest
	RequestedAt    time.Time
	ExpiresAt      time.Time
}

func ValidateProvisionRequest(request ProvisionRequest) error {
	authority := BootstrapAuthority{SchemaVersion: request.SchemaVersion, OrganizationID: request.OrganizationID,
		BootstrapID: request.BootstrapID, ActorID: request.ActorID, State: BootstrapActive, Version: 1,
		ExpiresAt: request.ExpiresAt, CreatedAt: request.RequestedAt}
	if !identifierPattern.MatchString(request.RequestID) || ValidateBootstrapAuthority(authority) != nil ||
		request.Capability.Purpose != webaccess.PurposeLocalActivation || webaccess.ValidateCorrelationDigest(request.Capability) != nil {
		return ErrInvalidContract
	}
	return nil
}

type ProvisionResult struct {
	Authority BootstrapAuthority
	Replayed  bool
}

type ActivationRequest struct {
	SchemaVersion            string
	RequestID                string
	OrganizationID           string
	BootstrapID              string
	ExpectedBootstrapVersion uint64
	Capability               webaccess.OpaqueValue `json:"-"`
	Proof                    identityproof.ActivationExpectation
	RequestedAt              time.Time
}

// PrivateBrowserAuthority is the server-authored, non-secret portion of one
// private-browser activation request. The browser supplies only the installer
// capability; tenant, proof, identity selection and expected versions never
// come from form fields.
type PrivateBrowserAuthority struct {
	SchemaVersion            string
	RequestID                string
	OrganizationID           string
	BootstrapID              string
	ExpectedBootstrapVersion uint64
	Proof                    identityproof.ActivationExpectation
}

func ValidatePrivateBrowserAuthority(authority PrivateBrowserAuthority) error {
	if authority.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(authority.RequestID) ||
		webaccess.ValidateOrganizationID(authority.OrganizationID) != nil || !identifierPattern.MatchString(authority.BootstrapID) ||
		authority.ExpectedBootstrapVersion == 0 || identityproof.ValidateActivationExpectation(authority.Proof) != nil ||
		authority.Proof.OrganizationID != authority.OrganizationID {
		return ErrInvalidContract
	}
	return nil
}

func (authority PrivateBrowserAuthority) Bind(capability webaccess.OpaqueValue, requestedAt time.Time) (ActivationRequest, error) {
	request := ActivationRequest{SchemaVersion: authority.SchemaVersion, RequestID: authority.RequestID,
		OrganizationID: authority.OrganizationID, BootstrapID: authority.BootstrapID,
		ExpectedBootstrapVersion: authority.ExpectedBootstrapVersion, Capability: capability,
		Proof: authority.Proof, RequestedAt: requestedAt}
	if ValidatePrivateBrowserAuthority(authority) != nil || ValidateActivationRequest(request) != nil {
		return ActivationRequest{}, ErrInvalidContract
	}
	return request, nil
}

func ValidateActivationRequest(request ActivationRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || !identifierPattern.MatchString(request.BootstrapID) ||
		request.ExpectedBootstrapVersion == 0 || request.Capability.Reveal() == "" ||
		identityproof.ValidateActivationExpectation(request.Proof) != nil || request.Proof.OrganizationID != request.OrganizationID ||
		!canonicalTime(request.RequestedAt) {
		return ErrInvalidContract
	}
	return nil
}

type Result struct {
	SchemaVersion             string    `json:"schema_version"`
	RequestID                 string    `json:"request_id"`
	OrganizationID            string    `json:"organization_id"`
	ProviderConfigVersion     uint64    `json:"provider_config_version"`
	ProofSetID                string    `json:"proof_set_id"`
	GroupID                   string    `json:"group_id"`
	GroupVersion              uint64    `json:"group_version"`
	PrimaryAccountID          string    `json:"primary_account_id"`
	PrimaryLifecycleVersion   uint64    `json:"primary_lifecycle_version"`
	PrimaryRevocationVersion  uint64    `json:"primary_revocation_version"`
	RecoveryAccountID         string    `json:"recovery_account_id"`
	RecoveryLifecycleVersion  uint64    `json:"recovery_lifecycle_version"`
	RecoveryRevocationVersion uint64    `json:"recovery_revocation_version"`
	BootstrapID               string    `json:"bootstrap_id"`
	BootstrapVersion          uint64    `json:"bootstrap_version"`
	ActivatedAt               time.Time `json:"activated_at"`
	Replayed                  bool      `json:"replayed"`
}

func ValidateResult(result Result) error {
	if result.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(result.RequestID) ||
		webaccess.ValidateOrganizationID(result.OrganizationID) != nil || result.ProviderConfigVersion == 0 ||
		!identifierPattern.MatchString(result.ProofSetID) || result.GroupID != adminauthority.BuiltInGroupID || result.GroupVersion == 0 ||
		!accountIDPattern.MatchString(result.PrimaryAccountID) || result.PrimaryLifecycleVersion == 0 ||
		result.PrimaryRevocationVersion == 0 || !accountIDPattern.MatchString(result.RecoveryAccountID) ||
		result.RecoveryAccountID == result.PrimaryAccountID || result.RecoveryLifecycleVersion == 0 ||
		result.RecoveryRevocationVersion == 0 || !identifierPattern.MatchString(result.BootstrapID) ||
		result.BootstrapVersion == 0 || !canonicalTime(result.ActivatedAt) {
		return ErrInvalidContract
	}
	return nil
}

func canonicalTime(value time.Time) bool { return !value.IsZero() && value.Location() == time.UTC }
