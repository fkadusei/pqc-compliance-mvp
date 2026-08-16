package discovery

import (
	"errors"
	"time"
)

const (
	CollectorOperationsSchemaVersion = "1.0.0"
	CollectorTelemetryWindow         = 24 * time.Hour

	CollectorRunAuthorized = "AUTHORIZED"
	CollectorRunComplete   = "COMPLETE"
	CollectorRunFailed     = "FAILED"
	CollectorRunExpired    = "EXPIRED"

	CollectorRecoveryOperatorRetry = "OPERATOR_RETRY"
	CollectorRecoveryTransient     = "TRANSIENT_FAILURE"
	CollectorRecoveryLostResponse  = "LOST_RESPONSE"
)

// CollectorTelemetry is an identifier-free, fixed-vocabulary operational
// summary. It deliberately contains no tenant, actor, asset, repository, run,
// provider, credential, signature, payload, path, or raw-error fields.
type CollectorTelemetry struct {
	SchemaVersion     string           `json:"schema_version"`
	WindowStart       time.Time        `json:"window_start"`
	WindowEnd         time.Time        `json:"window_end"`
	AuthorizedRuns    int64            `json:"authorized_runs"`
	CompletedRuns     int64            `json:"completed_runs"`
	FailedRuns        int64            `json:"failed_runs"`
	ExpiredRuns       int64            `json:"expired_runs"`
	RecoveryRequests  int64            `json:"recovery_requests"`
	FailureCodeCounts map[string]int64 `json:"failure_code_counts"`
}

// CollectorRunInspection is an exact-run operator projection. Repository,
// asset, scope, collector, provider, payload, credential and raw-error details
// remain outside this response.
type CollectorRunInspection struct {
	SchemaVersion     string     `json:"schema_version"`
	RunID             string     `json:"run_id"`
	State             string     `json:"state"`
	AuthorizedAt      time.Time  `json:"authorized_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	CompletedAt       *time.Time `json:"completed_at,omitempty"`
	FailureCode       string     `json:"failure_code,omitempty"`
	RecoveryRequested bool       `json:"recovery_requested"`
	RetryEligible     bool       `json:"retry_eligible"`
}

type CollectorRecoveryRequest struct {
	SchemaVersion string `json:"schema_version"`
	RequestID     string `json:"request_id"`
	ReasonCode    string `json:"reason_code"`
}

type CollectorRecoveryRecord struct {
	SchemaVersion    string    `json:"schema_version"`
	RequestID        string    `json:"request_id"`
	SourceRunID      string    `json:"source_run_id"`
	ReplacementRunID string    `json:"replacement_run_id"`
	ReasonCode       string    `json:"reason_code"`
	State            string    `json:"state"`
	RequestedAt      time.Time `json:"requested_at"`
}

func ValidateCollectorTelemetry(value CollectorTelemetry) error {
	if value.SchemaVersion != CollectorOperationsSchemaVersion || value.WindowStart.IsZero() || value.WindowEnd.IsZero() ||
		!isUTC(value.WindowStart) || !isUTC(value.WindowEnd) || !value.WindowEnd.After(value.WindowStart) ||
		value.WindowEnd.Sub(value.WindowStart) != CollectorTelemetryWindow || value.AuthorizedRuns < 0 ||
		value.CompletedRuns < 0 || value.FailedRuns < 0 || value.ExpiredRuns < 0 || value.RecoveryRequests < 0 {
		return errors.New("discovery collector: invalid telemetry")
	}
	for code, count := range value.FailureCodeCounts {
		if !validCollectorFailureCode(code) || count < 0 {
			return errors.New("discovery collector: invalid telemetry failure code")
		}
	}
	return nil
}

func ValidateCollectorRecoveryRequest(value CollectorRecoveryRequest) error {
	if value.SchemaVersion != CollectorOperationsSchemaVersion || !identityPattern.MatchString(value.RequestID) ||
		!validCollectorRecoveryReason(value.ReasonCode) {
		return errors.New("discovery collector: invalid recovery request")
	}
	return nil
}

func ValidateCollectorRunInspection(value CollectorRunInspection) error {
	if value.SchemaVersion != CollectorOperationsSchemaVersion || !identityPattern.MatchString(value.RunID) ||
		value.AuthorizedAt.IsZero() || value.ExpiresAt.IsZero() || !isUTC(value.AuthorizedAt) || !isUTC(value.ExpiresAt) ||
		!value.ExpiresAt.After(value.AuthorizedAt) || value.ExpiresAt.Sub(value.AuthorizedAt) > time.Hour {
		return errors.New("discovery collector: invalid run inspection")
	}
	switch value.State {
	case CollectorRunAuthorized, CollectorRunExpired:
		if value.CompletedAt != nil || value.FailureCode != "" || value.RecoveryRequested || value.RetryEligible {
			return errors.New("discovery collector: open run inspection has outcome fields")
		}
	case CollectorRunComplete:
		if value.CompletedAt == nil || value.CompletedAt.IsZero() || !isUTC(*value.CompletedAt) || value.FailureCode != "" ||
			value.RecoveryRequested || value.RetryEligible {
			return errors.New("discovery collector: complete inspection is inconsistent")
		}
	case CollectorRunFailed:
		if value.CompletedAt == nil || value.CompletedAt.IsZero() || !isUTC(*value.CompletedAt) ||
			!validCollectorFailureCode(value.FailureCode) || value.RetryEligible == value.RecoveryRequested {
			return errors.New("discovery collector: failed inspection is inconsistent")
		}
	default:
		return errors.New("discovery collector: unsupported inspection state")
	}
	return nil
}

func ValidateCollectorRecoveryRecord(value CollectorRecoveryRecord) error {
	if value.SchemaVersion != CollectorOperationsSchemaVersion || !identityPattern.MatchString(value.RequestID) ||
		!identityPattern.MatchString(value.SourceRunID) || !identityPattern.MatchString(value.ReplacementRunID) ||
		!validCollectorRecoveryReason(value.ReasonCode) || value.State != "DISPATCHED" || value.RequestedAt.IsZero() ||
		!isUTC(value.RequestedAt) {
		return errors.New("discovery collector: invalid recovery record")
	}
	return nil
}

func validCollectorRecoveryReason(value string) bool {
	switch value {
	case CollectorRecoveryOperatorRetry, CollectorRecoveryTransient, CollectorRecoveryLostResponse:
		return true
	default:
		return false
	}
}
