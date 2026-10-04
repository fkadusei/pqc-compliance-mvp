package cryptodb

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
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

// Only the closed C8B profile can supply a declared selector; multiple
// co-located factories never become one coherent digest/property tuple.
func CSharpHashFactoryDigest(facts []string) string {
	if len(facts) != 1 {
		return ""
	}
	parts := strings.Split(facts[0], "; ")
	if len(parts) != 4 || parts[1] != "hash-factory" || parts[3] != "provenance=bounded-csharp-hash-v1" {
		return ""
	}
	for _, pair := range [][2]string{{"MD5", "MD5"}, {"SHA1", "SHA-1"}, {"SHA256", "SHA-256"}, {"SHA384", "SHA-384"}, {"SHA512", "SHA-512"}, {"SHA3_256", "SHA3-256"}, {"SHA3_384", "SHA3-384"}, {"SHA3_512", "SHA3-512"}} {
		if parts[0] == pair[0]+".Create(<redacted>)" && parts[2] == "declared-digest="+pair[1] {
			return pair[1]
		}
	}
	return ""
}

func CSharpHashFactoryLabelDigest(label string) string {
	for _, digest := range []string{"MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512"} {
		if label == digest+" (hash factory)" {
			return digest
		}
	}
	return ""
}

// JavaFactoryConfiguration reads only the closed C7B fact profile. Duplicate,
// substituted, noncanonical or compound same-line metadata remains unresolved.
func JavaFactoryConfiguration(facts []string) (string, int) {
	if len(facts) != 1 {
		return "", 0
	}
	parts := strings.Split(facts[0], "; ")
	if len(parts) < 2 || parts[0] != "KeyGenerator.getInstance(<unresolved>)" && parts[0] != "KeyGenerator.getInstance(<configured>)" || parts[1] != "factory-observation" {
		return "", 0
	}
	algorithm, bits := "", 0
	for _, part := range parts[2:] {
		if strings.HasPrefix(part, "configured-algorithm=") {
			value := strings.TrimPrefix(part, "configured-algorithm=")
			if algorithm != "" || JavaFactoryAlgorithmLabel(value) == "" {
				return "", 0
			}
			algorithm = value
		} else if strings.HasPrefix(part, "configured-key-size-bits=") {
			value := strings.TrimPrefix(part, "configured-key-size-bits=")
			n, err := strconv.Atoi(value)
			if bits != 0 || err != nil || n < 1 || n > 65536 || strconv.Itoa(n) != value {
				return "", 0
			}
			bits = n
		} else {
			return "", 0
		}
	}
	if (parts[0] == "KeyGenerator.getInstance(<configured>)") != (algorithm != "") {
		return "", 0
	}
	return algorithm, bits
}

func JavaFactoryAlgorithmLabel(selector string) string {
	switch selector {
	case "AES":
		return "AES (key factory)"
	case "DES":
		return "DES (key factory)"
	case "DESede":
		return "TDEA (key factory)"
	case "ChaCha20":
		return "ChaCha20 (key factory)"
	case "HmacMD5":
		return "HMAC-MD5 (key factory)"
	case "HmacSHA1":
		return "HMAC-SHA-1 (key factory)"
	case "HmacSHA256":
		return "HMAC-SHA-256 (key factory)"
	case "HmacSHA384":
		return "HMAC-SHA-384 (key factory)"
	case "HmacSHA512":
		return "HMAC-SHA-512 (key factory)"
	}
	return ""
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
