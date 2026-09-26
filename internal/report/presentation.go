package report

import "github.com/example/pqcscan/internal/model"

type findingGroup struct {
	Title    string
	Findings []model.Finding
}

// These helpers project stored decisions; they never evaluate target content.
func findingStatus(f model.Finding) string {
	if f.Suppressed {
		return "SUPPRESSED"
	}
	if f.Assessment == nil {
		return "HISTORICAL"
	}
	switch f.Assessment.Status {
	case model.Red, model.Yellow, model.Green, model.Gray:
		return string(f.Assessment.Status)
	default:
		return "HISTORICAL"
	}
}

func counts(findings []model.Finding) map[string]int {
	out := map[string]int{"RED": 0, "INVESTIGATION": 0}
	for _, f := range findings {
		s := findingStatus(f)
		out[s]++
		if s == "GRAY" || s == "YELLOW" || s == "HISTORICAL" {
			out["INVESTIGATION"]++
		}
	}
	return out
}

func groups(findings []model.Finding) []findingGroup {
	all := []findingGroup{{Title: "Action required"}, {Title: "Needs investigation"}, {Title: "Acceptable within assessed scope"}, {Title: "Suppressed observations"}}
	for _, f := range findings {
		i := 1
		if f.Suppressed {
			i = 3
		} else if f.Assessment != nil {
			if f.Assessment.Status == model.Red {
				i = 0
			} else if f.Assessment.Status == model.Green {
				i = 2
			}
		}
		all[i].Findings = append(all[i].Findings, f)
	}
	var out []findingGroup
	for _, g := range all {
		if len(g.Findings) > 0 {
			out = append(out, g)
		}
	}
	return out
}
func statusLabel(s model.Status) string {
	switch s {
	case model.Red:
		return "Action required"
	case model.Green:
		return "Acceptable within assessed scope"
	case model.Yellow:
		return "Transition or review required"
	default:
		return "Needs investigation"
	}
}
func nextAction(f model.Finding) string {
	switch f.RuleID {
	case "md5", "sha1":
		return "Confirm whether security depends on this hash. Replace disallowed cryptographic uses under the approved policy; do not treat an apparent checksum as proven non-security use."
	case "pbkdf2":
		return "Establish purpose, salt, PRF and iteration count. Select an organization-approved, measured work factor; the historical minimum is not a recommended target."
	case "hmac":
		return "Establish key strength, hash, tag length and protocol requirements before approving this MAC."
	case "insecure-rng":
		return "Replace security-sensitive general-purpose randomness with a platform cryptographic randomness API and review affected secrets and tokens."
	case "static-nonce":
		return "Verify nonce construction and reuse across encryptions; apply the algorithm's uniqueness or unpredictability requirements."
	}
	if f.Remediation != "" {
		return f.Remediation
	}
	return "Review the observed operation and missing parameters with the asset owner against the selected policy."
}
