package dashboard

import (
	"encoding/json"
	"errors"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

const (
	NPMRecordedComparison  = "RECORDED_COMPARISON"
	NPMLegacyNotRecorded   = "LEGACY_NOT_RECORDED"
	NPMImportNotApplicable = "IMPORT_NOT_APPLICABLE"
	MaximumNPMItems        = 100
)

var ErrInvalidNPMProjection = errors.New("dashboard: accepted npm comparison projection is invalid")

type NPMReconciliationAssessment struct {
	State      string         `json:"state"`
	Comparison *NPMComparison `json:"comparison,omitempty"`
}

type NPMComparison struct {
	EvidenceBasis string              `json:"evidence_basis"`
	Total         int                 `json:"total"`
	Truncated     bool                `json:"truncated"`
	Counts        NPMComparisonCounts `json:"counts"`
	Items         []NPMComparisonItem `json:"items"`
}

type NPMComparisonCounts struct {
	Matched  int `json:"matched"`
	Conflict int `json:"conflict"`
	Unknown  int `json:"unknown"`
}

type NPMComparisonItem struct {
	Name                       string `json:"name"`
	Scope                      string `json:"scope"`
	RequestedVersion           string `json:"requested_version"`
	RootRequestedVersion       string `json:"root_requested_version,omitempty"`
	TopLevelRecordedVersion    string `json:"top_level_recorded_version,omitempty"`
	AdditionalRecordedVersions int    `json:"additional_recorded_versions"`
	State                      string `json:"state"`
	Reason                     string `json:"reason"`
}

// ProjectNativeNPM projects only reviewed, safe scalar evidence. The result is
// not an installed-package, algorithm-use, policy or posture decision.
func ProjectNativeNPM(value model.Report, jobVersion, resultVersion, storedReportVersion string) (NPMReconciliationAssessment, error) {
	if storedReportVersion != value.SchemaVersion {
		return NPMReconciliationAssessment{}, ErrInvalidNPMProjection
	}
	body, err := json.Marshal(value)
	if err != nil || report.ValidateJSON(body) != nil {
		return NPMReconciliationAssessment{}, ErrInvalidNPMProjection
	}
	if value.SchemaVersion == "1.4.0" || value.SchemaVersion == "1.5.0" {
		legacy := jobVersion == execution.JobSchemaVersion && resultVersion == execution.ResultSchemaVersion
		policy := jobVersion == execution.PolicyJobSchemaVersion && resultVersion == execution.PolicyResultSchemaVersion && value.SchemaVersion == "1.5.0"
		if value.NPMReconciliation != nil || (!legacy && !policy) {
			return NPMReconciliationAssessment{}, ErrInvalidNPMProjection
		}
		return NPMReconciliationAssessment{State: NPMLegacyNotRecorded}, nil
	}
	if value.SchemaVersion != "1.6.0" || value.NPMReconciliation == nil || jobVersion != execution.NPMJobSchemaVersion || resultVersion != execution.PolicyResultSchemaVersion {
		return NPMReconciliationAssessment{}, ErrInvalidNPMProjection
	}
	claims := value.NPMReconciliation.Claims
	comparison := NPMComparison{EvidenceBasis: "TARGET_CONTROLLED_RECORDS", Total: len(claims), Truncated: len(claims) > MaximumNPMItems,
		Items: make([]NPMComparisonItem, 0, min(len(claims), MaximumNPMItems))}
	for index, claim := range claims {
		switch claim.State {
		case "MATCHED_ROOT_RECORD":
			comparison.Counts.Matched++
		case "CONFLICT":
			comparison.Counts.Conflict++
		case "UNKNOWN":
			comparison.Counts.Unknown++
		default:
			return NPMReconciliationAssessment{}, ErrInvalidNPMProjection
		}
		if index < MaximumNPMItems {
			comparison.Items = append(comparison.Items, NPMComparisonItem{Name: claim.Name, Scope: claim.Scope, RequestedVersion: claim.RequestedVersion,
				RootRequestedVersion: claim.RootRequestedVersion, TopLevelRecordedVersion: claim.TopLevelRecordedVersion,
				AdditionalRecordedVersions: claim.AdditionalRecordedVersions, State: claim.State, Reason: claim.Reason})
		}
	}
	return NPMReconciliationAssessment{State: NPMRecordedComparison, Comparison: &comparison}, nil
}

func ImportedNPM() NPMReconciliationAssessment {
	return NPMReconciliationAssessment{State: NPMImportNotApplicable}
}
