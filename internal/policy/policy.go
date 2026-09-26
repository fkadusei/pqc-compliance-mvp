package policy

import "github.com/example/pqcscan/internal/model"

const Version = "evidence-assessment-v2"

// QuantumStatus never treats absence of a risk flag as proof of readiness.
// The current evidence contract has no complete quantum acceptance profile.
// Algorithm names, parameters and co-occurrence cannot supply missing proof.
func QuantumStatus(f model.Finding) model.Status {
	if f.QuantumRisk {
		return model.Red
	}
	return model.Gray
}

// Evaluate preserves known vulnerabilities even beside PQC observations.
func Evaluate(findings []model.Finding, coverage model.Coverage, scanErrors int) model.Status {
	for _, f := range findings {
		if !f.Suppressed && QuantumStatus(f) == model.Red {
			return model.Red
		}
	}
	return model.Gray
}

// FindingAssessment combines dimensions without discarding their explanations.
func FindingAssessment(f model.Finding) model.Assessment {
	status, reason := model.Gray, "Quantum readiness is not established by the collected evidence."
	if f.QuantumRisk {
		status, reason = model.Red, "The observed public-key construction is vulnerable to quantum attack; migration is required."
	}
	if f.Classical != nil && f.Classical.Status == model.Red {
		status, reason = model.Red, f.Classical.Reason
	}
	for _, s := range f.Standards {
		if s.Status == model.ComplianceDisallowed {
			status, reason = model.Red, s.Reason
			break
		}
	}
	if status != model.Red && f.Classical != nil && f.Classical.Status != model.Green {
		reason = f.Classical.Reason
	}
	return model.Assessment{Version: Version, Status: status, Reason: reason}
}

func Annotate(findings []model.Finding) []model.Finding {
	out := append([]model.Finding(nil), findings...)
	for i := range out {
		out[i].Status = QuantumStatus(out[i])
		a := FindingAssessment(out[i])
		out[i].Assessment = &a
	}
	return out
}

func Overall(findings []model.Finding, coverage model.Coverage, scanErrors int) model.Assessment {
	a := model.Assessment{Version: Version, Status: model.Gray, Reason: "Readiness is not established. Required quantum-security evidence is not available; review observations and coverage."}
	for _, f := range findings {
		if !f.Suppressed && FindingAssessment(f).Status == model.Red {
			a.Status, a.Reason = model.Red, "Action required: at least one active observation fails the built-in assessment. Passing observations do not cancel failures."
			break
		}
	}
	if scanErrors > 0 || !coverage.Complete() {
		a.Reason += " Coverage is incomplete; additional issues may be undiscovered."
	}
	return a
}
