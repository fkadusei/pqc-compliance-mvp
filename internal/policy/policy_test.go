package policy

import (
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestEvaluate(t *testing.T) {
	complete := model.Coverage{FilesDiscovered: 1, FilesScanned: 1}
	incomplete := model.Coverage{FilesDiscovered: 2, FilesScanned: 1, FilesUnsupported: 1}
	cases := []struct {
		name     string
		f        []model.Finding
		coverage model.Coverage
		errors   int
		want     model.Status
	}{{"none", nil, complete, 0, model.Gray}, {"risk", []model.Finding{{QuantumRisk: true}}, incomplete, 0, model.Red}, {"mixed", []model.Finding{{QuantumRisk: true}, {Category: "post-quantum"}}, incomplete, 0, model.Yellow}, {"safe", []model.Finding{{Category: "symmetric"}}, complete, 0, model.Green}, {"all suppressed", []model.Finding{{QuantumRisk: true, Suppressed: true}}, complete, 0, model.Gray}, {"suppressed risk", []model.Finding{{QuantumRisk: true, Suppressed: true}, {Category: "symmetric"}}, complete, 0, model.Green}, {"incomplete", []model.Finding{{Category: "symmetric"}}, incomplete, 0, model.Gray}, {"error", []model.Finding{{Category: "symmetric"}}, complete, 1, model.Gray}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Evaluate(c.f, c.coverage, c.errors); got != c.want {
				t.Fatalf("got %s want %s", got, c.want)
			}
		})
	}
}
