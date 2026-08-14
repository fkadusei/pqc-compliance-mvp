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
	Tokens      []string     `json:"tokens,omitempty"`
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
	for _, token := range r.Tokens {
		if containsToken(line, strings.ToLower(token)) {
			return true
		}
	}
	return false
}

func containsToken(value, token string) bool {
	for offset := 0; offset <= len(value)-len(token); {
		index := strings.Index(value[offset:], token)
		if index < 0 {
			return false
		}
		index += offset
		beforeOK := index == 0 || !identifierByte(value[index-1])
		after := index + len(token)
		afterOK := after == len(value) || !identifierByte(value[after])
		if beforeOK && afterOK {
			return true
		}
		offset = index + 1
	}
	return false
}

func identifierByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9' || value == '_'
}
