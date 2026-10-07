package sourcecontext

import (
	"errors"
	"reflect"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/model"
)

var errFindingSourceContext = errors.New("finding source context is unavailable or inconsistent")

// BuildCandidate constructs the canonical report-1.7 source-context value.
// It does not enable 1.7 production, sign a report, select a deployed build,
// determine purpose, or change a finding or action count. Only exact Go AST
// test-file facts are eligible; all other roles remain unresolved.
func BuildCandidate(r model.Report) (model.FindingSourceContext, error) {
	if r.SchemaVersion != "1.7.0" || r.Asset.Type != "repository" || r.ToolVersion == "" ||
		r.GeneratedAt.IsZero() || r.GeneratedAt.Location() != time.UTC ||
		len(r.Findings) > model.FindingSourceContextMaxFindings {
		return model.FindingSourceContext{}, errFindingSourceContext
	}
	eligible := make([]string, 0)
	seen := make(map[string]bool, len(r.Findings))
	// Suppressed findings remain report evidence. Their source context is
	// counted and classified exactly like active findings; suppression affects
	// policy action/summary separately and cannot erase this inventory.
	for _, finding := range r.Findings {
		if !model.ValidLocalFindingID(finding.ID) || seen[finding.ID] {
			return model.FindingSourceContext{}, errFindingSourceContext
		}
		seen[finding.ID] = true
		role, _ := classify(finding)
		if role == model.LocalRoleGoTestSource && finding.Location.Line > 0 {
			eligible = append(eligible, finding.ID)
		}
	}
	sort.Strings(eligible)
	shown := len(eligible)
	if shown > model.FindingSourceContextMaxEntries {
		shown = model.FindingSourceContextMaxEntries
	}
	context := model.FindingSourceContext{
		SchemaVersion:     model.FindingSourceContextSchemaVersion,
		EvidenceTrust:     model.FindingSourceContextTrust,
		BuildSelection:    model.FindingSourceContextUnverified,
		Purpose:           model.FindingSourceContextUnverified,
		FindingCount:      len(r.Findings),
		GoTestSourceCount: shown,
		UnresolvedCount:   len(r.Findings) - shown,
		Withheld:          len(eligible) - shown,
		Entries:           make([]model.FindingSourceContextEntry, shown),
	}
	for i, id := range eligible[:shown] {
		context.Entries[i] = model.FindingSourceContextEntry{
			FindingID: id, SourceRole: model.LocalRoleGoTestSource, Basis: model.LocalRoleBasisGoTestSuffix,
		}
	}
	return context, nil
}

// ValidateCandidate independently rederives the canonical context from the
// report's signed fields. A target-controlled path or runner-supplied label
// cannot grant a production action exemption; this value has no such field.
func ValidateCandidate(r model.Report) error {
	if r.SourceContext == nil {
		return errFindingSourceContext
	}
	expected, err := BuildCandidate(r)
	if err != nil || !reflect.DeepEqual(expected, *r.SourceContext) {
		return errFindingSourceContext
	}
	return nil
}
