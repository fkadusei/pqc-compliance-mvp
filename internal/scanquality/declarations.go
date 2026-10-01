package scanquality

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/example/pqcscan/internal/model"
)

// Declaration is a desired direct dependency, not evidence of algorithm use.
type Declaration struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
	Scope     string `json:"scope"`
}

// DeclarationMetrics are deliberately separate from finding/parameter metrics.
// A wrong version or scope is an unmatched observation and a missed expectation.
type DeclarationMetrics struct {
	Expected       int      `json:"expected"`
	Observed       int      `json:"observed"`
	Correct        int      `json:"correct"`
	FalsePositives int      `json:"false_positives"`
	FalseNegatives int      `json:"false_negatives"`
	Precision      *float64 `json:"precision"`
	Recall         *float64 `json:"recall"`
}

func (m *DeclarationMetrics) add(other DeclarationMetrics) {
	m.Expected += other.Expected
	m.Observed += other.Observed
	m.Correct += other.Correct
	m.FalsePositives += other.FalsePositives
	m.FalseNegatives += other.FalseNegatives
	m.Precision = ratio(m.Correct, m.Observed)
	m.Recall = ratio(m.Correct, m.Expected)
}

func scoreDeclarations(tc Case, components []model.Component) *DeclarationMetrics {
	m := &DeclarationMetrics{Expected: len(tc.Declarations), Observed: len(components)}
	used := make([]bool, len(components))
	for _, want := range tc.Declarations {
		for i, got := range components {
			if !used[i] && got.Name == want.Name && got.Version == want.Version && got.Ecosystem == want.Ecosystem && got.DependencyType == want.Scope &&
				got.Type == "crypto-library-dependency" && filepath.ToSlash(got.Path) == tc.Filename && len(got.Algorithms) == 0 {
				used[i] = true
				m.Correct++
				break
			}
		}
	}
	m.FalsePositives = m.Observed - m.Correct
	m.FalseNegatives = m.Expected - m.Correct
	m.Precision = ratio(m.Correct, m.Observed)
	m.Recall = ratio(m.Correct, m.Expected)
	return m
}

func validateDeclarations(tc Case) error {
	invalid := errors.New("invalid declaration oracle")
	if tc.Profile != "direct-manifests" {
		if tc.Declarations != nil {
			return invalid
		}
		return nil
	}
	if tc.Declarations == nil || len(tc.Declarations) > 64 || len(tc.Expected) != 0 {
		return invalid
	}
	seen := map[Declaration]bool{}
	for _, d := range tc.Declarations {
		if seen[d] {
			return invalid
		}
		seen[d] = true
		for _, s := range []string{d.Name, d.Version, d.Ecosystem, d.Scope} {
			if s == "" || len(s) > 256 || strings.ContainsAny(s, "\x00\r\n") {
				return invalid
			}
		}
		switch d.Ecosystem {
		case "go", "npm", "pypi", "maven", "nuget":
		default:
			return invalid
		}
		switch d.Scope {
		case "runtime", "development", "compile":
		default:
			return invalid
		}
	}
	return nil
}
