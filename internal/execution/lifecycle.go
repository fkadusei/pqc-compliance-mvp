package execution

import (
	"errors"
	"regexp"
	"time"
)

// FailureStage and FailureCode are deliberately closed vocabularies. Workers
// may retain a raw provider error in private process memory, but only these
// non-sensitive classifications may cross the control-plane boundary.
type FailureStage string

const (
	FailureStageAcquire   FailureStage = "ACQUIRE"
	FailureStageScan      FailureStage = "SCAN"
	FailureStageCleanup   FailureStage = "CLEANUP"
	FailureStageConstruct FailureStage = "CONSTRUCT_RESULT"
	FailureStageSign      FailureStage = "SIGN_RESULT"
	FailureStageOutbox    FailureStage = "PERSIST_OUTBOX"
	FailureStageResource  FailureStage = "RESOURCE_GOVERNANCE"
)

type FailureCode string

const (
	FailureTargetAcquisition FailureCode = "TARGET_ACQUISITION_FAILED"
	FailureTargetIdentity    FailureCode = "TARGET_IDENTITY_INVALID"
	FailureScan              FailureCode = "SCAN_FAILED"
	FailureCleanup           FailureCode = "CLEANUP_FAILED"
	FailureResultInvalid     FailureCode = "RESULT_INVALID"
	FailureSigning           FailureCode = "SIGNING_FAILED"
	FailureOutbox            FailureCode = "OUTBOX_PERSIST_FAILED"
	FailureRuntimeExceeded   FailureCode = "JOB_RUNTIME_EXCEEDED"
)

type FailureDisposition string

const (
	FailureRetryQueued  FailureDisposition = "RETRY_QUEUED"
	FailureTerminal     FailureDisposition = "FAILED"
	FailureDeadLettered FailureDisposition = "DEAD_LETTERED"
	FailureCancelled    FailureDisposition = "CANCELLED"
)

type LeaseHeartbeat struct {
	JobID           string    `json:"job_id"`
	LeaseID         string    `json:"lease_id"`
	LeaseAttempt    uint64    `json:"lease_attempt"`
	ExpiresAt       time.Time `json:"expires_at"`
	Active          bool      `json:"active"`
	CancelRequested bool      `json:"cancel_requested"`
	JobState        JobState  `json:"job_state"`
}

type JobFailureReport struct {
	ReportID     string       `json:"report_id"`
	JobID        string       `json:"job_id"`
	LeaseID      string       `json:"lease_id"`
	LeaseAttempt uint64       `json:"lease_attempt"`
	Stage        FailureStage `json:"stage"`
	Code         FailureCode  `json:"code"`
	Retryable    bool         `json:"retryable"`
}

type JobFailureDecision struct {
	ReportID    string             `json:"report_id"`
	JobID       string             `json:"job_id"`
	Disposition FailureDisposition `json:"disposition"`
	JobState    JobState           `json:"job_state"`
	Attempt     uint64             `json:"attempt"`
	RecordedAt  time.Time          `json:"recorded_at"`
}

var lifecycleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func ValidateJobFailureReport(report JobFailureReport) error {
	if !lifecycleIDPattern.MatchString(report.ReportID) || !lifecycleIDPattern.MatchString(report.JobID) || !lifecycleIDPattern.MatchString(report.LeaseID) || report.LeaseAttempt == 0 {
		return errors.New("validate job failure report: identifiers and positive lease attempt are required")
	}
	switch report.Stage {
	case FailureStageAcquire, FailureStageScan, FailureStageCleanup, FailureStageConstruct, FailureStageSign, FailureStageOutbox, FailureStageResource:
	default:
		return errors.New("validate job failure report: unsupported failure stage")
	}
	switch report.Code {
	case FailureTargetAcquisition, FailureTargetIdentity, FailureScan, FailureCleanup, FailureResultInvalid, FailureSigning, FailureOutbox, FailureRuntimeExceeded:
	default:
		return errors.New("validate job failure report: unsupported failure code")
	}
	if (report.Stage == FailureStageResource) != (report.Code == FailureRuntimeExceeded) {
		return errors.New("validate job failure report: resource stage and runtime code must be paired")
	}
	return nil
}
