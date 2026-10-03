package scanquality

import (
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"testing"
)

func TestJavaConfigurationDemonstrationHasExplicitMeaning(t *testing.T) {
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/java-factory-configuration", Asset: model.Asset{ID: "java-configuration-demo", Name: "Synthetic Java configuration", Type: "repository"}})
	if err != nil || len(r.Findings) != 5 || r.Status == model.Green || r.Classical.Status != model.Red {
		t.Fatalf("demo scan: %v", err)
	}
	wants := map[int]struct {
		rule   string
		size   int
		status model.Status
	}{13: {"java-key-generator-factory", 256, model.Gray}, 19: {"hmac", 0, model.Red}, 23: {"java-key-generator-factory", 0, model.Red}, 27: {"java-key-generator-factory", 0, model.Gray}, 33: {"java-mac-factory", 0, model.Gray}}
	for _, f := range r.Findings {
		w, ok := wants[f.Location.Line]
		if !ok || f.RuleID != w.rule || f.Parameters.KeySizeBits != w.size || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.Operation != model.OperationUnknown || f.Classical.Status != w.status || f.Use != "factory-observation" {
			t.Fatalf("invented/missing fixture semantics: %+v", f)
		}
		delete(wants, f.Location.Line)
	}
	if len(wants) > 0 {
		t.Fatal("demonstration site missed")
	}
}
