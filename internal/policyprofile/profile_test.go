package policyprofile

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

const testRulesetDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestProfileValidationDigestAndCompatibility(t *testing.T) {
	profile := testProfile()
	if err := Validate(profile); err != nil {
		t.Fatal(err)
	}
	first, err := Digest(profile)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Digest(profile)
	if err != nil || first != second || !strings.HasPrefix(first, "sha3-384:") || len(first) != 105 {
		t.Fatalf("digest is not deterministic: first=%q second=%q err=%v", first, second, err)
	}
	input := CompatibilityInput{EngineVersion: "0.24.0", JobSchemaVersion: "1.0.0", ReportSchemaVersion: "1.4.0", RulesetDigest: testRulesetDigest}
	if err := CheckCompatibility(profile, input); err != nil {
		t.Fatal(err)
	}
	input.EngineVersion = "9.9.9"
	if err := CheckCompatibility(profile, input); err == nil || !strings.Contains(err.Error(), "engine version") {
		t.Fatalf("incompatible engine accepted: %v", err)
	}
	if !ActiveAt(profile, profile.EffectiveAt) || ActiveAt(profile, profile.EffectiveAt.Add(-time.Nanosecond)) || ActiveAt(profile, *profile.ExpiresAt) {
		t.Fatal("effective window contract failed")
	}
}

func TestProfileRejectsPrivateKeyMarkersInDescriptiveFields(t *testing.T) {
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Description = "-----BEGIN PRIVATE KEY-----synthetic" },
		func(p *Profile) { p.Rules[0].Reference = "-----BEGIN RSA PRIVATE KEY-----synthetic" },
		func(p *Profile) { p.Source.Title = "-----BEGIN EC PRIVATE KEY-----synthetic" },
	} {
		p := testProfile()
		change(&p)
		if Validate(p) == nil {
			t.Fatal("private-key marker admitted to a policy profile")
		}
	}
}

func TestDigestAlgorithmRegistryAndLegacyVerification(t *testing.T) {
	profile := testProfile()
	tests := []struct {
		algorithm DigestAlgorithm
		prefix    string
		length    int
	}{
		{DigestSHA256, "sha256:", 71},
		{DigestSHA384, "sha384:", 103},
		{DigestSHA3_384, "sha3-384:", 105},
		{DigestSHA3_512, "sha3-512:", 137},
	}
	for _, test := range tests {
		t.Run(string(test.algorithm), func(t *testing.T) {
			digest, err := DigestWithAlgorithm(profile, test.algorithm)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(digest, test.prefix) || len(digest) != test.length {
				t.Fatalf("unexpected digest encoding %q", digest)
			}
			parsedAlgorithm, value, err := ParseDigest(digest)
			if err != nil || parsedAlgorithm != test.algorithm || len(value) != (test.length-len(test.prefix))/2 {
				t.Fatalf("parse digest: algorithm=%q bytes=%d err=%v", parsedAlgorithm, len(value), err)
			}
			if err := VerifyDigest(profile, digest); err != nil {
				t.Fatal(err)
			}
		})
	}

	legacy, err := DigestWithAlgorithm(profile, DigestSHA256)
	if err != nil || VerifyDigest(profile, legacy) != nil {
		t.Fatalf("legacy SHA-256 profile digest is not verifiable: digest=%q err=%v", legacy, err)
	}
	changed := profile
	changed.Description = "Different immutable content."
	if err := VerifyDigest(changed, legacy); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("changed content matched legacy digest: %v", err)
	}
}

func TestDigestAlgorithmRegistryFailsClosed(t *testing.T) {
	invalid := []string{
		"",
		"md5:" + strings.Repeat("0", 32),
		"sha1:" + strings.Repeat("0", 40),
		"SHA256:" + strings.Repeat("0", 64),
		"sha256:" + strings.Repeat("A", 64),
		"sha256:" + strings.Repeat("0", 62),
		"sha3-384:" + strings.Repeat("0", 64),
		"sha3-512:" + strings.Repeat("z", 128),
	}
	for _, digest := range invalid {
		if err := ValidateDigest(digest); err == nil {
			t.Errorf("invalid digest %q was accepted", digest)
		}
	}
	if _, err := DigestWithAlgorithm(testProfile(), DigestAlgorithm("tenant-selected")); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unregistered digest algorithm was accepted: %v", err)
	}
}

func TestSchemaAndSemanticValidationShareDigestAllowlist(t *testing.T) {
	profile := testProfile()
	profile.Compatibility.RulesetDigests = []string{"sha3-384:" + strings.Repeat("0", 96)}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatalf("reviewed SHA3-384 compatibility digest was rejected: %v", err)
	}

	profile.Compatibility.RulesetDigests = []string{"sha1:" + strings.Repeat("0", 40)}
	data, err = json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err == nil {
		t.Fatal("SHA-1 compatibility digest was accepted by schema or semantic validation")
	}
}

func TestParseRejectsExecutableAndUnknownConfiguration(t *testing.T) {
	if _, err := Parse(make([]byte, MaxProfileBytes+1)); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("oversized profile was not rejected: %v", err)
	}
	profile := testProfile()
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(data)
	if err != nil || parsed.ID != profile.ID {
		t.Fatalf("valid profile did not parse: profile=%+v err=%v", parsed, err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	raw["script"] = "system(target_input)"
	malicious, _ := json.Marshal(raw)
	if _, err := Parse(malicious); err == nil {
		t.Fatal("unknown executable configuration was accepted")
	}

	delete(raw, "script")
	rules := raw["rules"].([]any)
	rule := rules[0].(map[string]any)
	selector := rule["selector"].(map[string]any)
	selector["operations"] = []any{"execute-target-code"}
	malicious, _ = json.Marshal(raw)
	if _, err := Parse(malicious); err == nil {
		t.Fatal("target-controlled operation was accepted")
	}
}

func TestProfileSemanticValidationFailsClosed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Profile)
		want   string
	}{
		{"lowercase jurisdiction", func(profile *Profile) { profile.Jurisdictions = []string{"de"} }, "jurisdiction"},
		{"non-https source", func(profile *Profile) { profile.Source.URI = "file:///etc/passwd" }, "source"},
		{"empty selector", func(profile *Profile) { profile.Rules[0].Selector = Selector{} }, "selector"},
		{"duplicate rule", func(profile *Profile) { profile.Rules = append(profile.Rules, profile.Rules[0]) }, "duplicate"},
		{"bad minimum", func(profile *Profile) { profile.Rules[0].Requirement.Minimum = 0 }, "minimum"},
		{"acceptable violation", func(profile *Profile) { profile.Rules[0].Violation = model.ComplianceAcceptable }, "violation"},
		{"bad expiry", func(profile *Profile) { value := profile.EffectiveAt; profile.ExpiresAt = &value }, "expiry"},
		{"missing compatibility", func(profile *Profile) { profile.Compatibility.EngineVersions = nil }, "engine version"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			profile := testProfile()
			test.mutate(&profile)
			err := Validate(profile)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}

func TestDocumentedSchemaMatchesEmbeddedSchema(t *testing.T) {
	// Structural equality allows documentation formatting to remain readable.
	var embedded, documented any
	if err := json.Unmarshal(Schema(), &embedded); err != nil {
		t.Fatal(err)
	}
	documentedBytes := readDocumentedSchema(t)
	if err := json.Unmarshal(documentedBytes, &documented); err != nil {
		t.Fatal(err)
	}
	embeddedJSON, _ := json.Marshal(embedded)
	documentedJSON, _ := json.Marshal(documented)
	if string(embeddedJSON) != string(documentedJSON) {
		t.Fatal("documented policy profile schema differs from embedded schema")
	}
}

func testProfile() Profile {
	effective := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC)
	return Profile{
		SchemaVersion: SchemaVersion,
		ID:            "org-001.crypto-baseline",
		Version:       "2026.1",
		Name:          "Organization cryptographic baseline",
		Description:   "Adds an organization key-strength floor without changing raw scanner evidence.",
		Issuer:        Issuer{ID: "org-001", Name: "Example Organization", Type: AuthorityOrganization},
		Mode:          ModeEnforced,
		Jurisdictions: []string{"US"},
		Industries:    []string{"financial-services"},
		EffectiveAt:   effective,
		ExpiresAt:     &expires,
		Source:        Source{Title: "Cryptographic Standard", URI: "urn:example:security:cryptography:2026", PublishedAt: effective.Add(-24 * time.Hour)},
		Compatibility: Compatibility{EngineVersions: []string{"0.24.0"}, JobSchemaVersions: []string{"1.0.0"}, ReportSchemaVersions: []string{"1.4.0"}, RulesetDigests: []string{testRulesetDigest}},
		Rules: []Rule{{
			ID: "rsa-minimum", Title: "RSA minimum strength", Reference: "ORG-CRYPTO-4.2",
			Selector:    Selector{CryptoRules: []string{"rsa"}, Operations: []model.CryptoOperation{model.OperationSigning, model.OperationKeyGeneration}},
			Requirement: Requirement{Kind: RequirementMinimumKeyBits, Minimum: 3072}, Violation: model.ComplianceDisallowed,
		}},
	}
}
