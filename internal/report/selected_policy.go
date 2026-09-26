package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/policyresult"
)

type policyRow struct {
	policyresult.Decision
	Algorithm string
	Location  model.Location
}
type selectedPolicyView struct {
	policyresult.Result
	Rows                                      []policyRow
	Passed, Failed, Unresolved, NotApplicable int
	PolicyJSON                                string
}
type reportView struct {
	model.Report
	SelectedPolicy *selectedPolicyView
}

// HTMLWithPolicy displays two associated artifacts without changing
// either assessment or inventing a multi-policy combined posture.
func HTMLWithPolicy(path string, r model.Report, p policyresult.Result) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := ValidateJSON(body); err != nil {
		return err
	}
	if err := policyresult.MatchReport(r, p); err != nil {
		return err
	}
	facts := map[string]model.Finding{}
	for _, f := range r.Findings {
		facts[f.ID] = f
	}
	v := &selectedPolicyView{Result: p, Passed: p.Summary[policyresult.Pass], Failed: p.Summary[policyresult.Fail], Unresolved: p.Summary[policyresult.Unknown], NotApplicable: p.Summary[policyresult.NotApplicable]}
	if p.EvaluatedPolicy != nil {
		body, err := json.MarshalIndent(p.EvaluatedPolicy, "", "  ")
		if err != nil {
			return err
		}
		v.PolicyJSON = string(body)
	}
	for _, d := range p.Decisions {
		f := facts[d.FindingID]
		v.Rows = append(v.Rows, policyRow{Decision: d, Algorithm: f.Algorithm, Location: f.Location})
	}
	return writeAtomic(path, func(w io.Writer) error { return page.Execute(w, reportView{Report: r, SelectedPolicy: v}) })
}

func requirementText(d policyresult.Decision) string {
	switch d.Requirement {
	case policyprofile.RequirementMinimumKeyBits:
		return fmt.Sprintf("Key size: at least %d bits", d.Minimum)
	case policyprofile.RequirementMinimumKDFIterations:
		return fmt.Sprintf("At least %d iterations", d.Minimum)
	case policyprofile.RequirementMinimumTagBits:
		return fmt.Sprintf("Tag length: at least %d bits", d.Minimum)
	case policyprofile.RequirementAllowedTLSVersions:
		return fmt.Sprintf("Allowed protocol: %v", d.AllowedValues)
	case policyprofile.RequirementKnownOperationContext:
		return "Known operation with HIGH detection confidence"
	case policyprofile.RequirementDeny:
		return "Matching use prohibited by this policy"
	default:
		return "Unsupported requirement"
	}
}

func ruleRequirementText(r policyprofile.Rule) string {
	return requirementText(policyresult.Decision{Requirement: r.Requirement.Kind, Minimum: r.Requirement.Minimum, AllowedValues: r.Requirement.AllowedValues})
}

func decisionReason(code string) string {
	switch code {
	case "MINIMUM_MET":
		return "The observed value meets this requirement; this is not a readiness approval."
	case "BELOW_MINIMUM":
		return "The observed value is below the policy minimum."
	case "PROHIBITED_OBSERVATION":
		return "The observation matches a prohibition in this policy."
	case "SELECTOR_MISMATCH":
		return "Known selector facts place this observation outside this rule."
	case "PROTOCOL_ALLOWED":
		return "The observed protocol is in the policy allowlist."
	case "PROTOCOL_NOT_ALLOWED":
		return "The observed protocol is not in the policy allowlist."
	case "OPERATION_OBSERVED":
		return "Operation context was identified; cryptographic safety is assessed separately."
	default:
		return "Required evidence or supported context is missing; review the evidence."
	}
}
func outcomeClass(o policyresult.Outcome) string {
	if o == policyresult.Fail {
		return "RED"
	}
	if o == policyresult.Pass {
		return "policy-pass"
	}
	return "GRAY"
}
