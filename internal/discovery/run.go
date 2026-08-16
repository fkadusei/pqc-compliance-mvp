package discovery

import (
	"errors"
	"time"
)

const (
	CollectorRunOutcomeSchemaVersion = "1.0.0"
	CollectorSystemActorType         = "repository-collector"
)

var ErrNoCollectorRunAvailable = errors.New("discovery collector: no governed run available")

// CollectorRunOutcome is the immutable, secret-free completion record for one
// previously issued CollectorAuthority. It contains coverage only; provider
// payloads, credentials, URLs, source, findings, and raw errors are forbidden.
type CollectorRunOutcome struct {
	SchemaVersion string            `json:"schema_version"`
	RunID         string            `json:"run_id"`
	Coverage      CollectorCoverage `json:"coverage"`
	CompletedAt   time.Time         `json:"completed_at"`
}

type CollectorCredentialAuthorization struct {
	SchemaVersion string             `json:"schema_version"`
	Authority     CollectorAuthority `json:"authority"`
}

func ValidateCollectorCoverage(coverage CollectorCoverage) error {
	if !identityPattern.MatchString(coverage.ScopeID) || coverage.ExpectedTargets != 1 ||
		coverage.ObservedTargets < 0 || coverage.ObservedTargets > coverage.ExpectedTargets {
		return errors.New("discovery collector: invalid coverage identity or counts")
	}
	switch coverage.State {
	case CoverageComplete:
		if coverage.ObservedTargets != 1 || coverage.FailureCode != "" {
			return errors.New("discovery collector: complete coverage must observe the exact target")
		}
	case CoverageFailed:
		if coverage.ObservedTargets != 0 || !validCollectorFailureCode(coverage.FailureCode) {
			return errors.New("discovery collector: failed coverage requires one closed failure code")
		}
	default:
		return errors.New("discovery collector: unsupported coverage state")
	}
	return nil
}

func ValidateCollectorRunOutcome(outcome CollectorRunOutcome) error {
	if outcome.SchemaVersion != CollectorRunOutcomeSchemaVersion || !identityPattern.MatchString(outcome.RunID) ||
		outcome.CompletedAt.IsZero() || !isUTC(outcome.CompletedAt) || ValidateCollectorCoverage(outcome.Coverage) != nil {
		return errors.New("discovery collector: invalid run outcome")
	}
	return nil
}

func validCollectorFailureCode(code string) bool {
	switch code {
	case "CANCELLED", "AUTHORITY_REJECTED", "PROVIDER_UNAVAILABLE", "PROVIDER_STATE_REJECTED",
		"AUTHORITY_EXPIRED", "OBSERVATION_REJECTED", "INTAKE_UNAVAILABLE", "RUNNER_UNAVAILABLE":
		return true
	default:
		return false
	}
}
