package policy

import (
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestUnresolvedConstructorPreventsAllGreenConclusion(t *testing.T) {
	for _, rule := range []string{"aes-block", "gcm-block"} {
		findings := []model.Finding{{RuleID: rule, Category: "symmetric", Status: model.Gray}, {RuleID: "aes-gcm", Category: "symmetric", Status: model.Green}}
		if got := Evaluate(findings, model.Coverage{FilesDiscovered: 1, FilesScanned: 1}, 0); got != model.Gray {
			t.Fatalf("%s uncertainty was hidden by another safe observation", rule)
		}
	}
}
