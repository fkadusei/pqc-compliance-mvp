package cryptodb

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/example/pqcscan/internal/model"
	"strings"
)

//go:embed rules.json
var data []byte

type Rule struct {
	ID          string       `json:"id"`
	Algorithm   string       `json:"algorithm"`
	Category    string       `json:"category"`
	Use         string       `json:"use"`
	Status      model.Status `json:"status"`
	QuantumRisk bool         `json:"quantum_risk"`
	Patterns    []string     `json:"patterns"`
}
type Database struct {
	Version string `json:"version"`
	Rules   []Rule `json:"rules"`
}

func Load() (Database, error) {
	var d Database
	if err := json.Unmarshal(data, &d); err != nil {
		return d, fmt.Errorf("load CryptoDB: %w", err)
	}
	return d, nil
}
func (r Rule) Matches(line string) bool {
	line = strings.ToLower(line)
	for _, p := range r.Patterns {
		if strings.Contains(line, strings.ToLower(p)) {
			return true
		}
	}
	return false
}
