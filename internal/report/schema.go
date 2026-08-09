package report

import (
	_ "embed"
	"encoding/json"
	"fmt"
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
	if err := resolved.Validate(instance); err != nil {
		return fmt.Errorf("validate report schema: %w", err)
	}
	return nil
}
