package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
)

const (
	WebhookSecretGovernanceSchemaVersion = "1.0.0"
	WebhookSecretTelemetryWindow         = 24 * time.Hour
	MaxWebhookSecretValidity             = 366 * 24 * time.Hour
	MaxWebhookSecretOverlapSeconds       = int64((24 * time.Hour) / time.Second)

	WebhookSecretActive  WebhookSecretGovernanceState = "ACTIVE"
	WebhookSecretRevoked WebhookSecretGovernanceState = "REVOKED"

	WebhookSecretCompromised         WebhookSecretRevocationReason = "COMPROMISED"
	WebhookSecretCustodyUnavailable  WebhookSecretRevocationReason = "CUSTODY_UNAVAILABLE"
	WebhookSecretIntegrationDisabled WebhookSecretRevocationReason = "INTEGRATION_DISABLED"
	WebhookSecretOperatorEmergency   WebhookSecretRevocationReason = "OPERATOR_EMERGENCY"
)

type WebhookSecretGovernanceState string
type WebhookSecretRevocationReason string

// WebhookSecretActivationRequest contains only opaque provider references and
// bounded lifecycle metadata. The server supplies the effective time and
// derives any previous-version overlap from current authenticated governance.
type WebhookSecretActivationRequest struct {
	SchemaVersion          string    `json:"schema_version"`
	RequestID              string    `json:"request_id"`
	IntegrationID          string    `json:"integration_id"`
	ExpectedCurrentVersion int64     `json:"expected_current_version"`
	Reference              string    `json:"reference"`
	SecretVersion          string    `json:"secret_version"`
	ValidUntil             time.Time `json:"valid_until"`
	PreviousOverlapSeconds int64     `json:"previous_overlap_seconds"`
}

type WebhookSecretRevocationRequest struct {
	SchemaVersion          string                        `json:"schema_version"`
	RequestID              string                        `json:"request_id"`
	IntegrationID          string                        `json:"integration_id"`
	ExpectedCurrentVersion int64                         `json:"expected_current_version"`
	ReasonCode             WebhookSecretRevocationReason `json:"reason_code"`
}

// WebhookSecretGovernanceEvent is append-only organization governance. It
// contains no secret value, secret digest, provider response, signature, token,
// payload, Vault path, or credential.
type WebhookSecretGovernanceEvent struct {
	SchemaVersion     string                        `json:"schema_version"`
	OrganizationID    string                        `json:"organization_id"`
	IntegrationID     string                        `json:"integration_id"`
	GovernanceVersion int64                         `json:"governance_version"`
	RequestID         string                        `json:"request_id"`
	State             WebhookSecretGovernanceState  `json:"state"`
	Active            *WebhookSecretReference       `json:"active,omitempty"`
	Previous          *WebhookSecretReference       `json:"previous,omitempty"`
	RevocationReason  WebhookSecretRevocationReason `json:"revocation_reason_code,omitempty"`
	EffectiveAt       time.Time                     `json:"effective_at"`
}

type WebhookSecretGovernanceRecord struct {
	Event      WebhookSecretGovernanceEvent `json:"event"`
	Digest     string                       `json:"digest"`
	RecordedAt time.Time                    `json:"recorded_at"`
	RecordedBy string                       `json:"recorded_by"`
}

// WebhookSecretGovernanceStatus is a bounded administrator projection. Opaque
// references are deliberately absent; operators receive lifecycle/version
// state and fixed event counts without secret or provider material.
type WebhookSecretGovernanceStatus struct {
	SchemaVersion       string                       `json:"schema_version"`
	IntegrationID       string                       `json:"integration_id"`
	State               WebhookSecretGovernanceState `json:"state"`
	GovernanceVersion   int64                        `json:"governance_version"`
	ActiveSecretVersion string                       `json:"active_secret_version,omitempty"`
	ActiveNotAfter      *time.Time                   `json:"active_not_after,omitempty"`
	PreviousVersion     string                       `json:"previous_secret_version,omitempty"`
	PreviousNotAfter    *time.Time                   `json:"previous_not_after,omitempty"`
	RuntimeAvailable    bool                         `json:"runtime_available"`
	LastChangedAt       time.Time                    `json:"last_changed_at"`
	WindowStart         time.Time                    `json:"window_start"`
	WindowEnd           time.Time                    `json:"window_end"`
	ActivationEvents    int64                        `json:"activation_events"`
	RevocationEvents    int64                        `json:"revocation_events"`
}

// WebhookSecretReferenceAuthority derives the active/previous references from
// authenticated governance state. Provider bodies and route parameters are not
// authority inputs.
type WebhookSecretReferenceAuthority interface {
	CurrentWebhookSecretReferences(context.Context, SourceIdentity, time.Time) ([]WebhookSecretReference, error)
}

type WebhookSecretReferenceAuthorityFunc func(context.Context, SourceIdentity, time.Time) ([]WebhookSecretReference, error)

func (function WebhookSecretReferenceAuthorityFunc) CurrentWebhookSecretReferences(ctx context.Context,
	identity SourceIdentity, now time.Time) ([]WebhookSecretReference, error) {
	return function(ctx, identity, now)
}

func ValidateWebhookSecretActivationRequest(value WebhookSecretActivationRequest) error {
	if value.SchemaVersion != WebhookSecretGovernanceSchemaVersion || !identityPattern.MatchString(value.RequestID) ||
		!identityPattern.MatchString(value.IntegrationID) || !validSecretReference(value.Reference) ||
		!identityPattern.MatchString(value.SecretVersion) || value.ValidUntil.IsZero() || !isUTC(value.ValidUntil) ||
		value.ExpectedCurrentVersion < 0 || value.ExpectedCurrentVersion > 2147483647 ||
		value.PreviousOverlapSeconds < 0 || value.PreviousOverlapSeconds > MaxWebhookSecretOverlapSeconds {
		return errors.New("webhook secret governance: invalid activation request")
	}
	return validateWebhookSecretGovernanceSchema(value)
}

func ValidateWebhookSecretRevocationRequest(value WebhookSecretRevocationRequest) error {
	if value.SchemaVersion != WebhookSecretGovernanceSchemaVersion || !identityPattern.MatchString(value.RequestID) ||
		!identityPattern.MatchString(value.IntegrationID) || value.ExpectedCurrentVersion < 1 ||
		value.ExpectedCurrentVersion > 2147483647 || !validWebhookSecretRevocationReason(value.ReasonCode) {
		return errors.New("webhook secret governance: invalid revocation request")
	}
	return validateWebhookSecretGovernanceSchema(value)
}

func ValidateWebhookSecretGovernanceEvent(value WebhookSecretGovernanceEvent) error {
	if value.SchemaVersion != WebhookSecretGovernanceSchemaVersion || !identityPattern.MatchString(value.OrganizationID) ||
		!identityPattern.MatchString(value.IntegrationID) || value.GovernanceVersion < 1 || value.GovernanceVersion > 2147483647 ||
		!identityPattern.MatchString(value.RequestID) || value.EffectiveAt.IsZero() || !isUTC(value.EffectiveAt) {
		return errors.New("webhook secret governance: invalid event authority or chronology")
	}
	switch value.State {
	case WebhookSecretActive:
		if value.Active == nil || value.RevocationReason != "" {
			return errors.New("webhook secret governance: active event has invalid shape")
		}
		references := []WebhookSecretReference{*value.Active}
		if value.Previous != nil {
			references = append(references, *value.Previous)
		}
		if validateWebhookSecretReferences(references) != nil || !value.Active.NotBefore.Equal(value.EffectiveAt) {
			return errors.New("webhook secret governance: active references failed validation")
		}
	case WebhookSecretRevoked:
		if value.Active != nil || value.Previous != nil || !validWebhookSecretRevocationReason(value.RevocationReason) {
			return errors.New("webhook secret governance: revoked event has invalid shape")
		}
	default:
		return errors.New("webhook secret governance: unsupported state")
	}
	return nil
}

func ValidateWebhookSecretGovernanceStatus(value WebhookSecretGovernanceStatus) error {
	if value.SchemaVersion != WebhookSecretGovernanceSchemaVersion || !identityPattern.MatchString(value.IntegrationID) ||
		value.GovernanceVersion < 1 || value.LastChangedAt.IsZero() || !isUTC(value.LastChangedAt) ||
		value.WindowStart.IsZero() || value.WindowEnd.IsZero() || !isUTC(value.WindowStart) || !isUTC(value.WindowEnd) ||
		value.WindowEnd.Sub(value.WindowStart) != WebhookSecretTelemetryWindow || value.ActivationEvents < 0 || value.RevocationEvents < 0 {
		return errors.New("webhook secret governance: invalid status")
	}
	switch value.State {
	case WebhookSecretActive:
		if !identityPattern.MatchString(value.ActiveSecretVersion) || value.ActiveNotAfter == nil || value.ActiveNotAfter.IsZero() ||
			!isUTC(*value.ActiveNotAfter) {
			return errors.New("webhook secret governance: invalid active status")
		}
		if value.PreviousVersion == "" {
			if value.PreviousNotAfter != nil {
				return errors.New("webhook secret governance: incomplete previous status")
			}
		} else if !identityPattern.MatchString(value.PreviousVersion) || value.PreviousNotAfter == nil ||
			value.PreviousNotAfter.IsZero() || !isUTC(*value.PreviousNotAfter) {
			return errors.New("webhook secret governance: invalid previous status")
		}
	case WebhookSecretRevoked:
		if value.RuntimeAvailable || value.ActiveSecretVersion != "" || value.ActiveNotAfter != nil || value.PreviousVersion != "" || value.PreviousNotAfter != nil {
			return errors.New("webhook secret governance: revoked status exposes active material")
		}
	default:
		return errors.New("webhook secret governance: unsupported status state")
	}
	return nil
}

func DigestWebhookSecretActivationRequest(value WebhookSecretActivationRequest) (string, error) {
	if err := ValidateWebhookSecretActivationRequest(value); err != nil {
		return "", err
	}
	return digestWebhookSecretGovernance(value)
}

func DigestWebhookSecretRevocationRequest(value WebhookSecretRevocationRequest) (string, error) {
	if err := ValidateWebhookSecretRevocationRequest(value); err != nil {
		return "", err
	}
	return digestWebhookSecretGovernance(value)
}

func DigestWebhookSecretGovernanceEvent(value WebhookSecretGovernanceEvent) (string, error) {
	if err := ValidateWebhookSecretGovernanceEvent(value); err != nil {
		return "", err
	}
	return digestWebhookSecretGovernance(value)
}

func digestWebhookSecretGovernance(value any) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("webhook secret governance: encode digest input: %w", err)
	}
	return contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
}

func validateWebhookSecretGovernanceSchema(value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return errors.New("webhook secret governance: encode request")
	}
	if err := validateSchema(webhookSecretGovernanceSchema, body); err != nil {
		return errors.New("webhook secret governance: request schema rejected")
	}
	return nil
}

func validWebhookSecretRevocationReason(value WebhookSecretRevocationReason) bool {
	switch value {
	case WebhookSecretCompromised, WebhookSecretCustodyUnavailable, WebhookSecretIntegrationDisabled, WebhookSecretOperatorEmergency:
		return true
	default:
		return false
	}
}
