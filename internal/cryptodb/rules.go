package cryptodb

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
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
	CallTokens  []string     `json:"call_tokens,omitempty"`
	ContextAny  []string     `json:"context_any,omitempty"`
}
type Database struct {
	Version string `json:"version"`
	Rules   []Rule `json:"rules"`
}

// EmbeddedDigest identifies the exact product-owned rules bytes, not target input.
func EmbeddedDigest() (string, error) {
	return contentdigest.Compute(data, contentdigest.DefaultAlgorithm)
}

// EmbeddedDigestWithAlgorithm verifies legacy SHA-256 job pins without
// allowing a target or tenant to choose an algorithm at runtime.
func EmbeddedDigestWithAlgorithm(algorithm contentdigest.Algorithm) (string, error) {
	return contentdigest.Compute(data, algorithm)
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
	matched := false
	for _, p := range r.Patterns {
		if strings.Contains(line, strings.ToLower(p)) {
			matched = true
			break
		}
	}
	if !matched {
		for _, token := range r.Tokens {
			if containsToken(line, strings.ToLower(token)) {
				matched = true
				break
			}
		}
	}
	if !matched {
		for _, token := range r.CallTokens {
			if containsCallToken(line, strings.ToLower(token)) {
				matched = true
				break
			}
		}
	}
	if !matched {
		return false
	}
	if len(r.ContextAny) == 0 {
		return true
	}
	for _, context := range r.ContextAny {
		if strings.Contains(line, strings.ToLower(context)) {
			return true
		}
	}
	return false
}

func containsCallToken(value, token string) bool {
	for offset := 0; offset <= len(value)-len(token); {
		index := strings.Index(value[offset:], token)
		if index < 0 {
			return false
		}
		index += offset
		beforeOK := index == 0 || !identifierByte(value[index-1])
		after := index + len(token)
		identifierEnd := after == len(value) || !identifierByte(value[after])
		for after < len(value) && (value[after] == ' ' || value[after] == '\t' || value[after] == '\r' || value[after] == '\n') {
			after++
		}
		if beforeOK && identifierEnd && after < len(value) && value[after] == '(' {
			return true
		}
		offset = index + 1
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
