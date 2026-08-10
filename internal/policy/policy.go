package policy

import "github.com/example/pqcscan/internal/model"

// Evaluate is deliberately deterministic: unknown/no coverage is GRAY;
// vulnerable asymmetric crypto is RED; a mixed/PQC transition is YELLOW;
// exclusively understood non-vulnerable/PQC inventory is GREEN.
func Evaluate(findings []model.Finding, coverage model.Coverage, scanErrors int) model.Status {
	if len(findings) == 0 {
		return model.Gray
	}
	hasRisk, hasPQC, hasUnknown, active := false, false, false, 0
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		active++
		if f.QuantumRisk {
			hasRisk = true
		}
		if f.Category == "post-quantum" {
			hasPQC = true
		}
		if f.Status == model.Gray {
			hasUnknown = true
		}
	}
	if active == 0 {
		return model.Gray
	}
	if hasRisk && hasPQC {
		return model.Yellow
	}
	if hasRisk {
		return model.Red
	}
	if scanErrors > 0 || !coverage.Complete() || hasUnknown {
		return model.Gray
	}
	return model.Green
}
