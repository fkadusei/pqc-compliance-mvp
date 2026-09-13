package providermanagement

import (
	"context"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

type IngressOperation string

const (
	IngressProviderRead      IngressOperation = "PROVIDER_READ"
	IngressProviderMutation  IngressOperation = "PROVIDER_MUTATION"
	IngressProviderTestStart IngressOperation = "PROVIDER_TEST_START"
	IngressProviderTestSave  IngressOperation = "PROVIDER_TEST_SAVE"
	IngressDirectoryTest     IngressOperation = "DIRECTORY_TEST"
	IngressPolicyRead        IngressOperation = "POLICY_READ"
	IngressPolicyMutation    IngressOperation = "POLICY_MUTATION"
)

func ValidateIngressOperation(operation IngressOperation) error {
	switch operation {
	case IngressProviderRead, IngressProviderMutation, IngressProviderTestStart, IngressProviderTestSave,
		IngressDirectoryTest, IngressPolicyRead, IngressPolicyMutation:
		return nil
	default:
		return ErrInvalidContract
	}
}

type IngressDecision struct {
	Allowed    bool
	RetryAfter time.Duration
}

func ValidateIngressDecision(decision IngressDecision) error {
	if decision.Allowed {
		if decision.RetryAfter != 0 {
			return ErrInvalidContract
		}
		return nil
	}
	if decision.RetryAfter < time.Second || decision.RetryAfter > time.Minute || decision.RetryAfter%time.Second != 0 {
		return ErrInvalidContract
	}
	return nil
}

// ProviderIngressAdmission authenticates the opaque session and coordinates a
// distributed admission decision. Browser route text never supplies tenant or
// actor authority.
type ProviderIngressAdmission interface {
	BrowserGovernanceSource
	AdmitProviderIngress(context.Context, webaccess.OpaqueValue, IngressOperation, time.Time) (IngressDecision, error)
}

const (
	MinimumOperationalRetentionDays = 1
	MaximumOperationalRetentionDays = 90
	MinimumProposalRetentionDays    = 30
	MaximumProposalRetentionDays    = 3650
	MinimumRetentionBatch           = 1
	MaximumRetentionBatch           = 1000
)

type RetentionRequest struct {
	SchemaVersion            string `json:"schema_version"`
	RequestID                string `json:"request_id"`
	OrganizationID           string `json:"organization_id"`
	OperationalRetentionDays uint16 `json:"operational_retention_days"`
	ProposalRetentionDays    uint16 `json:"proposal_retention_days"`
	BatchLimit               uint16 `json:"batch_limit"`
}

func ValidateRetentionRequest(request RetentionRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		request.OperationalRetentionDays < MinimumOperationalRetentionDays ||
		request.OperationalRetentionDays > MaximumOperationalRetentionDays ||
		request.ProposalRetentionDays < MinimumProposalRetentionDays ||
		request.ProposalRetentionDays > MaximumProposalRetentionDays ||
		request.BatchLimit < MinimumRetentionBatch || request.BatchLimit > MaximumRetentionBatch {
		return ErrInvalidContract
	}
	return nil
}

type RetentionResult struct {
	SchemaVersion            string    `json:"schema_version"`
	RequestID                string    `json:"request_id"`
	OrganizationID           string    `json:"organization_id"`
	OperationalRetentionDays uint16    `json:"operational_retention_days"`
	ProposalRetentionDays    uint16    `json:"proposal_retention_days"`
	BatchLimit               uint16    `json:"batch_limit"`
	OperationalCutoff        time.Time `json:"operational_cutoff"`
	ProposalCutoff           time.Time `json:"proposal_cutoff"`
	BrowserIntentsRemoved    uint16    `json:"browser_intents_removed"`
	FederatedAttemptsRemoved uint16    `json:"federated_attempts_removed"`
	DirectoryAttemptsRemoved uint16    `json:"directory_attempts_removed"`
	PolicyProposalsRemoved   uint16    `json:"policy_proposals_removed"`
	ExecutedAt               time.Time `json:"executed_at"`
	Replayed                 bool      `json:"replayed"`
}

func ValidateRetentionResult(result RetentionResult, request RetentionRequest) error {
	if ValidateRetentionRequest(request) != nil || result.SchemaVersion != SchemaVersion ||
		result.RequestID != request.RequestID || result.OrganizationID != request.OrganizationID ||
		result.OperationalRetentionDays != request.OperationalRetentionDays ||
		result.ProposalRetentionDays != request.ProposalRetentionDays || result.BatchLimit != request.BatchLimit ||
		!canonicalTime(result.OperationalCutoff) || !canonicalTime(result.ProposalCutoff) || !canonicalTime(result.ExecutedAt) ||
		!result.OperationalCutoff.Before(result.ExecutedAt) || !result.ProposalCutoff.Before(result.ExecutedAt) ||
		result.ExecutedAt.Sub(result.OperationalCutoff) != time.Duration(request.OperationalRetentionDays)*24*time.Hour ||
		result.ExecutedAt.Sub(result.ProposalCutoff) != time.Duration(request.ProposalRetentionDays)*24*time.Hour ||
		result.BrowserIntentsRemoved > request.BatchLimit || result.FederatedAttemptsRemoved > request.BatchLimit ||
		result.DirectoryAttemptsRemoved > request.BatchLimit || result.PolicyProposalsRemoved > request.BatchLimit {
		return ErrInvalidContract
	}
	return nil
}
