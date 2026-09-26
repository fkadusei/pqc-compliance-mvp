package policyresult

import (
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"time"
)

type Outcome string

const LocalScanContext = "local-scan-v1"

const (
	Pass          Outcome = "PASS"
	Fail          Outcome = "FAIL"
	Unknown       Outcome = "UNKNOWN"
	NotApplicable Outcome = "NOT_APPLICABLE"
)

type Decision struct {
	Reference            string                        `json:"reference"`
	AllowedValues        []string                      `json:"allowed_values,omitempty"`
	RuleID               string                        `json:"rule_id"`
	FindingID            string                        `json:"finding_id,omitempty"`
	Requirement          policyprofile.RequirementKind `json:"requirement"`
	Outcome              Outcome                       `json:"outcome"`
	Reason               string                        `json:"reason_code"`
	Minimum              int                           `json:"minimum,omitempty"`
	ObservedNumber       *int                          `json:"observed_number,omitempty"`
	ObservedValue        string                        `json:"observed_value,omitempty"`
	Violation            policyprofile.EnforcementMode `json:"enforcement_mode"`
	ViolationClass       model.ComplianceStatus        `json:"violation_class"`
	PreviouslySuppressed bool                          `json:"previously_suppressed,omitempty"`
}

type Result struct {
	EvaluatedPolicy     *policyprofile.Profile `json:"evaluated_policy,omitempty"`
	RulesetDigest       string                 `json:"ruleset_digest,omitempty"`
	RulesetVersion      string                 `json:"ruleset_version,omitempty"`
	SelectionAuthority  string                 `json:"selection_authority,omitempty"`
	Scope               string                 `json:"scope"`
	SchemaVersion       string                 `json:"schema_version"`
	EvaluatorVersion    string                 `json:"evaluator_version"`
	Mode                string                 `json:"mode"`
	EvidenceTrust       string                 `json:"evidence_trust"`
	ProfileID           string                 `json:"profile_id"`
	ProfileVersion      string                 `json:"profile_version"`
	ProfileDigest       string                 `json:"profile_digest"`
	EvidenceDigest      string                 `json:"evidence_digest"`
	EvidenceGeneratedAt time.Time              `json:"evidence_generated_at"`
	EvaluatedAt         time.Time              `json:"evaluated_at"`
	Outcome             Outcome                `json:"outcome"`
	CoverageComplete    bool                   `json:"coverage_complete"`
	Summary             map[Outcome]int        `json:"summary"`
	Decisions           []Decision             `json:"decisions"`
}
