package report

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/sourcecontext"
	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed report.schema.json
var schemaBytes []byte

func ValidateJSON(data []byte) error {
	var schema jsonschema.Schema
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		return fmt.Errorf("decode report schema: %w", err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return fmt.Errorf("resolve report schema: %w", err)
	}
	var instance any
	if err := json.Unmarshal(data, &instance); err != nil {
		return fmt.Errorf("decode report: %w", err)
	}
	if object, ok := instance.(map[string]any); ok && object["schema_version"] == "1.7.0" {
		if strictUniqueJSON(data, 16<<20, 64, 200000) != nil {
			return errors.New("ambiguous or unbounded report 1.7 JSON")
		}
	}
	if err := resolved.Validate(instance); err != nil {
		return errors.New("invalid report schema")
	}
	var r model.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return fmt.Errorf("decode report model: %w", err)
	}
	if r.SchemaVersion == "1.4.0" {
		if r.Assessment != nil {
			return fmt.Errorf("assessment requires report schema 1.5.0")
		}
		for _, f := range r.Findings {
			if f.Assessment != nil {
				return fmt.Errorf("assessment requires report schema 1.5.0")
			}
		}
	}
	if r.SchemaVersion == "1.5.0" || r.SchemaVersion == "1.6.0" || r.SchemaVersion == "1.7.0" {
		if r.Assessment == nil || *r.Assessment != policy.Overall(r.Findings, r.Coverage, len(r.Errors)) {
			return fmt.Errorf("inconsistent report assessment")
		}
		if r.Status != policy.Evaluate(r.Findings, r.Coverage, len(r.Errors)) {
			return fmt.Errorf("inconsistent quantum assessment")
		}
		counts := map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
		for _, f := range r.Findings {
			if f.Status != policy.QuantumStatus(f) || f.Assessment == nil || *f.Assessment != policy.FindingAssessment(f) {
				return fmt.Errorf("inconsistent finding assessment")
			}
			if !f.Suppressed {
				counts[f.Status]++
			}
		}
		if len(r.Summary) != len(counts) {
			return fmt.Errorf("inconsistent assessment summary")
		}
		for s, n := range counts {
			if got, ok := r.Summary[s]; !ok || got != n {
				return fmt.Errorf("inconsistent assessment summary")
			}
		}
	}
	if r.SchemaVersion == "1.6.0" {
		if err := validateNPMReconciliation(r); err != nil {
			return err
		}
	}
	if r.SchemaVersion == "1.7.0" {
		if err := sourcecontext.ValidateCandidate(r); err != nil {
			return errors.New("invalid finding source context")
		}
	}
	return nil
}
