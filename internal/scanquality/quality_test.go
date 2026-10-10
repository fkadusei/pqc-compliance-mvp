package scanquality

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestScoringCountsMissesDuplicatesAndParameterFailures(t *testing.T) {
	tc := Case{ID: "test", Profile: "go-stdlib", Expected: []Expected{
		{RuleID: "rsa", Line: 2, Parameters: map[string]json.RawMessage{"key_size_bits": json.RawMessage(`3072`)}},
		{RuleID: "ecc", Line: 3, Parameters: map[string]json.RawMessage{"operation": json.RawMessage(`"key-generation"`)}},
	}}
	findings := []model.Finding{
		{RuleID: "rsa", Location: model.Location{Line: 2}, Parameters: &model.CryptographicParameters{KeySizeBits: 2048}, Evidence: "QUALITY-SECRET-CANARY"},
		{RuleID: "rsa", Location: model.Location{Line: 2}},
		{RuleID: "md5", Location: model.Location{Line: 4}},
	}
	r := score(tc, findings)
	if r.Counts.TruePositives != 1 || r.Counts.FalsePositives != 2 || r.Counts.FalseNegatives != 1 || r.Counts.Duplicates != 1 || r.Counts.ParameterChecks != 2 || r.Counts.ParameterCorrect != 0 {
		t.Fatalf("counts=%+v", r.Counts)
	}
	body, _ := json.Marshal(r)
	if strings.Contains(string(body), "QUALITY-SECRET-CANARY") {
		t.Fatal("raw evidence exposed")
	}
	m := metrics(r.Counts)
	if *m.Precision != float64(1)/3 || *m.Recall != 0.5 || *m.ParameterAccuracy != 0 {
		t.Fatal("incorrect denominators")
	}
	if empty := metrics(Counts{}); empty.Precision != nil || empty.Recall != nil || empty.ParameterAccuracy != nil {
		t.Fatal("empty denominator became success")
	}
}

func TestScoringMissingParametersCountAgainstAccuracy(t *testing.T) {
	tc := Case{ID: "test", Expected: []Expected{{RuleID: "rsa", Line: 1, Parameters: map[string]json.RawMessage{"key_size_bits": json.RawMessage(`2048`)}}}}
	r := score(tc, []model.Finding{{RuleID: "rsa", Location: model.Location{Line: 1}}})
	if r.Counts.TruePositives != 1 || r.Counts.ParameterCorrect != 0 || len(r.Mismatches) != 1 {
		t.Fatal("missing parameters hidden")
	}
}

func TestScoringRejectsWrongSourceLocation(t *testing.T) {
	tc := Case{ID: "test", Filename: "expected.py", Expected: []Expected{{RuleID: "rsa", Line: 1}}}
	r := score(tc, []model.Finding{{RuleID: "rsa", Location: model.Location{File: "other.py", Line: 1}}})
	if r.Counts.TruePositives != 0 || r.Counts.FalsePositives != 1 || r.Counts.FalseNegatives != 1 {
		t.Fatal("observation from another source matched expected finding")
	}
}

func TestCorpusRejectsUnsafeOrUnboundCases(t *testing.T) {
	for _, mutate := range []func(*Corpus){
		func(c *Corpus) { c.Cases[0].Filename = "../escape.py" },
		func(c *Corpus) { c.Cases[0].Filename = "C:\\escape.py" },
		func(c *Corpus) { c.Cases[0].Profile = "unknown" },
		func(c *Corpus) { c.Cases[0].SourceKind = "production-qualified" },
		func(c *Corpus) { c.Cases[0].Expected = nil },
		func(c *Corpus) { c.Cases[1].ID = c.Cases[0].ID },
		func(c *Corpus) { c.Cases[0].Source = strings.Repeat("x", 65537) },
		func(c *Corpus) { c.Cases[0].Expected[0].Parameters["unrecognized"] = json.RawMessage(`1`) },
	} {
		c, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		mutate(&c)
		if validateCorpus(c) == nil {
			t.Fatal("invalid corpus accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, "test"); err == nil {
		t.Fatal("cancelled measurement succeeded")
	}
}

func TestSyntheticCorpusBaselineAndRepeatability(t *testing.T) {
	first, err := Run(t.Context(), "quality-test")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Run(t.Context(), "quality-test")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatal("nonrepeatable quality report")
	}
	var baseline struct {
		CorpusVersion  string          `json:"corpus_version"`
		MatrixVersion  string          `json:"matrix_version"`
		RulesetVersion string          `json:"ruleset_version"`
		Mode           string          `json:"parser_build_mode"`
		Cases          []CaseResult    `json:"cases"`
		Profiles       []ProfileResult `json:"profiles"`
	}
	body, err := os.ReadFile("testdata/baseline-" + parserBuildMode + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(body, &baseline); err != nil {
		t.Fatal(err)
	}
	// Preserve the original observation files and require unchanged synthetic
	// case/profile results across this explicit four-family ruleset migration.
	if baseline.CorpusVersion != first.CorpusVersion || baseline.MatrixVersion != "1.30.0" || baseline.RulesetVersion != "1.23.0" ||
		first.MatrixVersion != "1.31.0" || first.RulesetVersion != "1.24.0" || baseline.Mode != first.Mode ||
		!reflect.DeepEqual(first.Cases, baseline.Cases) || !reflect.DeepEqual(first.Profiles, baseline.Profiles) {
		t.Logf("versions: corpus %s/%s matrix %s/%s rules %s/%s mode %s/%s", baseline.CorpusVersion, first.CorpusVersion, baseline.MatrixVersion, first.MatrixVersion, baseline.RulesetVersion, first.RulesetVersion, baseline.Mode, first.Mode)
		for i := range first.Cases {
			if i >= len(baseline.Cases) || !reflect.DeepEqual(first.Cases[i], baseline.Cases[i]) {
				t.Logf("case mismatch at %d, observed=%#v baseline=%#v", i, first.Cases[i], baseline.Cases[i])
			}
		}
		if !reflect.DeepEqual(first.Profiles, baseline.Profiles) {
			t.Logf("profile metrics changed")
		}
		t.Fatal("measurement changed: inspect expected oracle, scanner differences and baseline; never regenerate expected findings from scanner output")
	}
	for _, r := range first.Cases {
		wantIncomplete := 0
		if r.Profile == "direct-manifests" {
			wantIncomplete = 1
		} // No analyzed source files; declaration is not usage coverage.
		if r.Counts.CollectionErrors != 0 || r.Counts.IncompleteCases != wantIncomplete {
			t.Fatalf("unexpected fixture collection failure: %s", r.ID)
		}
	}
	for _, p := range first.Profiles {
		if p.Metrics.Cases == 0 && p.Status != "not-exercised" {
			t.Fatal("unmeasured profile hidden")
		}
	}
}

func TestPublicExamplesHaveReviewedLocationsAndLicense(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Cases) != 47 {
		t.Fatal("unexpected corpus inventory")
	}
	license, err := os.ReadFile("public/go/LICENSE")
	if err != nil || !strings.Contains(string(license), "Copyright 2009 The Go Authors.") || !strings.Contains(string(license), "Redistribution and use") {
		t.Fatal("upstream license missing")
	}
	for _, tc := range c.Cases[39:41] {
		if tc.SourceKind != "licensed-public-example" || tc.Filename != "example_test.go" || len(tc.Expected) != 3 {
			t.Fatal("incorrect public case contract")
		}
		lines := strings.Split(tc.Source, "\n")
		for _, expected := range tc.Expected {
			if !strings.Contains(lines[expected.Line-1], expected.RuleID+".") {
				t.Fatal("reviewed location drifted")
			}
		}
		if !strings.Contains(tc.Source, "The Go Authors. All rights reserved.") {
			t.Fatal("copyright header absent")
		}
	}
}
