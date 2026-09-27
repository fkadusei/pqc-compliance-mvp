package report

import (
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestDisplayFiltersUseStoredStatusNotEnglishText(t *testing.T) {
	var fs []model.Finding
	for _, s := range []model.Status{model.Red, model.Yellow, model.Green, model.Gray} {
		f := model.Finding{Algorithm: "ACTION PASS REVIEW", Assessment: &model.Assessment{Status: s}}
		if findingStatus(f) != string(s) {
			t.Fatal("target text changed display category")
		}
		fs = append(fs, f)
	}
	fs = append(fs, model.Finding{}, model.Finding{Suppressed: true, Assessment: &model.Assessment{Status: model.Red}})
	c := counts(fs)
	if c["RED"] != 1 || c["INVESTIGATION"] != 3 || c["SUPPRESSED"] != 1 || c["GREEN"] != 1 {
		t.Fatalf("incorrect display counts: %v", c)
	}
}
