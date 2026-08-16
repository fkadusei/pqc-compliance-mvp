package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
)

const (
	LifecycleConfigSchemaVersion = "1.0.0"
	LifecycleEventSchemaVersion  = "1.0.0"
	RetirementSchemaVersion      = "1.0.0"
	MinCadenceSeconds            = 60
	MaxCadenceSeconds            = 31 * 24 * 60 * 60
	MaxFreshnessSeconds          = 2 * 366 * 24 * 60 * 60
	LifecycleSystemActorID       = "discovery-lifecycle-controller"
)

var ErrAssetRetired = errors.New("discovery lifecycle: asset is retired")

// LifecycleConfig is an immutable organization-administrator decision. It
// describes how often one governed asset is expected to produce evidence and
// when absent evidence loses freshness. It grants no network or scan authority.
type LifecycleConfig struct {
	SchemaVersion       string `json:"schema_version"`
	AssetID             string `json:"asset_id"`
	Version             int64  `json:"version"`
	SourceKind          string `json:"source_kind"`
	IntegrationID       string `json:"integration_id"`
	ScopeID             string `json:"scope_id"`
	CadenceSeconds      int64  `json:"cadence_seconds"`
	StaleAfterSeconds   int64  `json:"stale_after_seconds"`
	MissingAfterSeconds int64  `json:"missing_after_seconds"`
}

type LifecycleConfigRecord struct {
	Config    LifecycleConfig `json:"config"`
	Digest    string          `json:"digest"`
	CreatedAt time.Time       `json:"created_at"`
	CreatedBy string          `json:"created_by"`
}

type VisibilityState string

const (
	VisibilityAwaiting VisibilityState = "AWAITING"
	VisibilityCurrent  VisibilityState = "CURRENT"
	VisibilityStale    VisibilityState = "STALE"
	VisibilityMissing  VisibilityState = "MISSING"
	VisibilityRetired  VisibilityState = "RETIRED"
)

type VisibilityReason string

const (
	ReasonAwaitingFirstObservation VisibilityReason = "AWAITING_FIRST_OBSERVATION"
	ReasonObservationCurrent       VisibilityReason = "OBSERVATION_CURRENT"
	ReasonFreshnessExpired         VisibilityReason = "FRESHNESS_EXPIRED"
	ReasonExpectedEvidenceMissing  VisibilityReason = "EXPECTED_EVIDENCE_MISSING"
	ReasonAdministratorRetired     VisibilityReason = "ADMINISTRATOR_RETIRED"
)

// LifecycleEvent is append-only visibility metadata. It never contains source
// content, provider headers, credentials, findings, policy decisions, or keys.
type LifecycleEvent struct {
	SchemaVersion  string           `json:"schema_version"`
	OrganizationID string           `json:"organization_id"`
	AssetID        string           `json:"asset_id"`
	ConfigVersion  int64            `json:"config_version"`
	State          VisibilityState  `json:"state"`
	Reason         VisibilityReason `json:"reason"`
	BasisAt        time.Time        `json:"basis_at"`
	EffectiveAt    time.Time        `json:"effective_at"`
	RequestID      string           `json:"request_id,omitempty"`
	RetirementCode RetirementReason `json:"retirement_reason_code,omitempty"`
}

type LifecycleEventRecord struct {
	Event      LifecycleEvent `json:"event"`
	Digest     string         `json:"digest"`
	RecordedAt time.Time      `json:"recorded_at"`
	RecordedBy string         `json:"recorded_by"`
}

type LifecycleDecision struct {
	Event   LifecycleEvent `json:"event"`
	Digest  string         `json:"digest"`
	Changed bool           `json:"changed"`
}

type RetirementReason string

const (
	RetirementDecommissioned RetirementReason = "DECOMMISSIONED"
	RetirementDuplicate      RetirementReason = "DUPLICATE"
	RetirementReplaced       RetirementReason = "REPLACED"
)

type RetirementRequest struct {
	SchemaVersion string           `json:"schema_version"`
	RequestID     string           `json:"request_id"`
	AssetID       string           `json:"asset_id"`
	ReasonCode    RetirementReason `json:"reason_code"`
	EffectiveAt   time.Time        `json:"effective_at"`
}

func ValidateLifecycleConfig(config LifecycleConfig) error {
	if config.SchemaVersion != LifecycleConfigSchemaVersion || !assetIDPattern.MatchString(config.AssetID) ||
		config.Version < 1 || config.Version > 2147483647 {
		return errors.New("discovery lifecycle config: invalid schema, asset identity, or version")
	}
	if (config.SourceKind != SourceRepositoryWebhook && config.SourceKind != SourceRepositoryCollector) ||
		!identityPattern.MatchString(config.IntegrationID) ||
		!identityPattern.MatchString(config.ScopeID) {
		return errors.New("discovery lifecycle config: invalid source, integration, or scope authority")
	}
	if config.CadenceSeconds < MinCadenceSeconds || config.CadenceSeconds > MaxCadenceSeconds {
		return fmt.Errorf("discovery lifecycle config: cadence_seconds must be between %d and %d", MinCadenceSeconds, MaxCadenceSeconds)
	}
	if config.StaleAfterSeconds < config.CadenceSeconds || config.StaleAfterSeconds > MaxFreshnessSeconds {
		return errors.New("discovery lifecycle config: stale_after_seconds must be at least cadence_seconds and within the hard freshness bound")
	}
	if config.MissingAfterSeconds <= config.StaleAfterSeconds || config.MissingAfterSeconds > MaxFreshnessSeconds {
		return errors.New("discovery lifecycle config: missing_after_seconds must be greater than stale_after_seconds and within the hard freshness bound")
	}
	return nil
}

func DigestLifecycleConfig(config LifecycleConfig) (string, error) {
	if err := ValidateLifecycleConfig(config); err != nil {
		return "", err
	}
	return digestLifecycleValue(config)
}

func ValidateRetirementRequest(request RetirementRequest) error {
	if request.SchemaVersion != RetirementSchemaVersion || !identityPattern.MatchString(request.RequestID) ||
		!assetIDPattern.MatchString(request.AssetID) || request.EffectiveAt.IsZero() || !isUTC(request.EffectiveAt) {
		return errors.New("discovery retirement: invalid schema, request, asset, or effective time")
	}
	switch request.ReasonCode {
	case RetirementDecommissioned, RetirementDuplicate, RetirementReplaced:
		return nil
	default:
		return errors.New("discovery retirement: unsupported reason code")
	}
}

// EvaluateLifecycle deterministically derives visibility from server-governed
// time and the latest accepted observation. A prior retirement is terminal and
// cannot be undone by time or an untrusted provider event.
func EvaluateLifecycle(organizationID string, config LifecycleConfigRecord, latest *Record, previous *LifecycleEventRecord, now time.Time) (LifecycleDecision, error) {
	if !identityPattern.MatchString(organizationID) || ValidateLifecycleConfig(config.Config) != nil ||
		config.CreatedAt.IsZero() || !isUTC(config.CreatedAt) || now.IsZero() || !isUTC(now) || now.Before(config.CreatedAt) {
		return LifecycleDecision{}, errors.New("discovery lifecycle: invalid organization, config, or evaluation time")
	}
	if digest, err := DigestLifecycleConfig(config.Config); err != nil || digest != config.Digest {
		return LifecycleDecision{}, errors.New("discovery lifecycle: config digest verification failed")
	}
	if previous != nil {
		if err := ValidateLifecycleEvent(previous.Event); err != nil || previous.Event.OrganizationID != organizationID ||
			previous.Event.AssetID != config.Config.AssetID || previous.RecordedAt.IsZero() || !isUTC(previous.RecordedAt) ||
			previous.RecordedAt.After(now) || previous.Event.EffectiveAt.After(previous.RecordedAt) {
			return LifecycleDecision{}, errors.New("discovery lifecycle: previous event failed validation or tenant binding")
		}
		if digest, err := DigestLifecycleEvent(previous.Event); err != nil || digest != previous.Digest {
			return LifecycleDecision{}, errors.New("discovery lifecycle: previous event digest verification failed")
		}
		if previous.Event.State == VisibilityRetired {
			return LifecycleDecision{Event: previous.Event, Digest: previous.Digest, Changed: false}, nil
		}
	}
	anchor := config.CreatedAt
	state, reason, effectiveAt := VisibilityAwaiting, ReasonAwaitingFirstObservation, config.CreatedAt
	if latest == nil {
		missingAt := anchor.Add(time.Duration(config.Config.MissingAfterSeconds) * time.Second)
		if !now.Before(missingAt) {
			state, reason, effectiveAt = VisibilityMissing, ReasonExpectedEvidenceMissing, missingAt
		}
	} else {
		if err := ValidateObservation(latest.Observation); err != nil || latest.Observation.OrganizationID != organizationID ||
			latest.Observation.AssetID != config.Config.AssetID || latest.Observation.Source.IntegrationID != config.Config.IntegrationID ||
			latest.Observation.ObservedAt.After(now) || latest.AcceptedAt.IsZero() || !isUTC(latest.AcceptedAt) || latest.AcceptedAt.After(now) {
			return LifecycleDecision{}, errors.New("discovery lifecycle: latest observation failed authority, tenant, asset, or time validation")
		}
		observationDigest, observationErr := ObservationDigest(latest.Observation)
		stateDigest, stateErr := StateDigest(latest.Observation)
		if observationErr != nil || stateErr != nil || observationDigest != latest.ObservationDigest || stateDigest != latest.StateDigest ||
			(latest.Lifecycle != LifecycleNew && latest.Lifecycle != LifecycleChanged && latest.Lifecycle != LifecycleUnchanged) {
			return LifecycleDecision{}, errors.New("discovery lifecycle: latest observation digest or lifecycle verification failed")
		}
		anchor = latest.Observation.ObservedAt
		staleAt := anchor.Add(time.Duration(config.Config.StaleAfterSeconds) * time.Second)
		missingAt := anchor.Add(time.Duration(config.Config.MissingAfterSeconds) * time.Second)
		switch {
		case !now.Before(missingAt):
			state, reason, effectiveAt = VisibilityMissing, ReasonExpectedEvidenceMissing, missingAt
		case !now.Before(staleAt):
			state, reason, effectiveAt = VisibilityStale, ReasonFreshnessExpired, staleAt
		default:
			state, reason, effectiveAt = VisibilityCurrent, ReasonObservationCurrent, anchor
		}
	}
	event := LifecycleEvent{SchemaVersion: LifecycleEventSchemaVersion, OrganizationID: organizationID,
		AssetID: config.Config.AssetID, ConfigVersion: config.Config.Version, State: state,
		Reason: reason, BasisAt: anchor, EffectiveAt: effectiveAt}
	digest, err := DigestLifecycleEvent(event)
	if err != nil {
		return LifecycleDecision{}, err
	}
	changed := previous == nil || previous.Event.State != event.State || previous.Event.ConfigVersion != event.ConfigVersion
	if !changed {
		return LifecycleDecision{Event: previous.Event, Digest: previous.Digest, Changed: false}, nil
	}
	return LifecycleDecision{Event: event, Digest: digest, Changed: true}, nil
}

func BuildRetirementEvent(organizationID string, config LifecycleConfigRecord, request RetirementRequest, recordedAt time.Time) (LifecycleDecision, error) {
	if !identityPattern.MatchString(organizationID) || ValidateLifecycleConfig(config.Config) != nil ||
		ValidateRetirementRequest(request) != nil || request.AssetID != config.Config.AssetID ||
		config.CreatedAt.IsZero() || !isUTC(config.CreatedAt) || recordedAt.IsZero() || !isUTC(recordedAt) ||
		request.EffectiveAt.After(recordedAt) {
		return LifecycleDecision{}, errors.New("discovery retirement: request failed authority, config, asset, or time validation")
	}
	if digest, err := DigestLifecycleConfig(config.Config); err != nil || digest != config.Digest {
		return LifecycleDecision{}, errors.New("discovery retirement: config digest verification failed")
	}
	event := LifecycleEvent{SchemaVersion: LifecycleEventSchemaVersion, OrganizationID: organizationID,
		AssetID: request.AssetID, ConfigVersion: config.Config.Version, State: VisibilityRetired,
		Reason: ReasonAdministratorRetired, BasisAt: request.EffectiveAt, EffectiveAt: request.EffectiveAt,
		RequestID: request.RequestID, RetirementCode: request.ReasonCode}
	digest, err := DigestLifecycleEvent(event)
	if err != nil {
		return LifecycleDecision{}, err
	}
	return LifecycleDecision{Event: event, Digest: digest, Changed: true}, nil
}

func ValidateLifecycleEvent(event LifecycleEvent) error {
	if event.SchemaVersion != LifecycleEventSchemaVersion || !identityPattern.MatchString(event.OrganizationID) ||
		!assetIDPattern.MatchString(event.AssetID) || event.ConfigVersion < 1 || event.ConfigVersion > 2147483647 ||
		event.BasisAt.IsZero() || event.EffectiveAt.IsZero() || !isUTC(event.BasisAt) || !isUTC(event.EffectiveAt) {
		return errors.New("discovery lifecycle event: invalid schema, identity, version, or time")
	}
	if event.EffectiveAt.Before(event.BasisAt) {
		return errors.New("discovery lifecycle event: effective time precedes its basis")
	}
	switch event.State {
	case VisibilityAwaiting:
		if event.Reason != ReasonAwaitingFirstObservation || event.RequestID != "" || event.RetirementCode != "" || !event.EffectiveAt.Equal(event.BasisAt) {
			return errors.New("discovery lifecycle event: invalid awaiting shape")
		}
	case VisibilityCurrent:
		if event.Reason != ReasonObservationCurrent || event.RequestID != "" || event.RetirementCode != "" || !event.EffectiveAt.Equal(event.BasisAt) {
			return errors.New("discovery lifecycle event: invalid current shape")
		}
	case VisibilityStale:
		if event.Reason != ReasonFreshnessExpired || event.RequestID != "" || event.RetirementCode != "" {
			return errors.New("discovery lifecycle event: invalid stale shape")
		}
	case VisibilityMissing:
		if event.Reason != ReasonExpectedEvidenceMissing || event.RequestID != "" || event.RetirementCode != "" {
			return errors.New("discovery lifecycle event: invalid missing shape")
		}
	case VisibilityRetired:
		if event.Reason != ReasonAdministratorRetired || !identityPattern.MatchString(event.RequestID) || !event.EffectiveAt.Equal(event.BasisAt) ||
			(event.RetirementCode != RetirementDecommissioned && event.RetirementCode != RetirementDuplicate && event.RetirementCode != RetirementReplaced) {
			return errors.New("discovery lifecycle event: invalid retirement shape")
		}
	default:
		return errors.New("discovery lifecycle event: unsupported state")
	}
	return nil
}

func DigestLifecycleEvent(event LifecycleEvent) (string, error) {
	if err := ValidateLifecycleEvent(event); err != nil {
		return "", err
	}
	return digestLifecycleValue(event)
}

func digestLifecycleValue(value any) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("discovery lifecycle: encode digest input: %w", err)
	}
	return contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
}
