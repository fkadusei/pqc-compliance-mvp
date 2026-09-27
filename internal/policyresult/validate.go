// Package policyresult owns the policy-result wire contract independently of
// evaluation and rendering. A digest association is not a digital signature.
package policyresult

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/google/jsonschema-go/jsonschema"
)

//go:embed result.schema.json
var schemaBytes []byte

var ErrInvalid = errors.New("policy result is invalid or does not match report")

const MaxHostedResultBytes = 1 << 20

func Schema() []byte { return append([]byte(nil), schemaBytes...) }

func Marshal(r Result) ([]byte, error) {
	if err := validateSnapshot(r); err != nil {
		return nil, err
	}
	body, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, ErrInvalid
	}
	if r.SchemaVersion == "1.3.0" && len(body) > MaxHostedResultBytes {
		return nil, ErrInvalid
	}
	var schema jsonschema.Schema
	if json.Unmarshal(schemaBytes, &schema) != nil {
		return nil, ErrInvalid
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, ErrInvalid
	}
	var instance any
	if json.Unmarshal(body, &instance) != nil || resolved.Validate(instance) != nil {
		return nil, ErrInvalid
	}
	counts := map[Outcome]int{Pass: 0, Fail: 0, Unknown: 0, NotApplicable: 0}
	seen := map[string]bool{}
	for _, d := range r.Decisions {
		if !coherentDecision(d) {
			return nil, ErrInvalid
		}
		key := fmt.Sprintf("%d:%s%s", len(d.RuleID), d.RuleID, d.FindingID)
		if seen[key] {
			return nil, ErrInvalid
		}
		seen[key] = true
		counts[d.Outcome]++
	}
	for k, n := range counts {
		if got, ok := r.Summary[k]; !ok || got != n {
			return nil, ErrInvalid
		}
	}
	want := NotApplicable
	switch {
	case counts[Fail] > 0:
		want = Fail
	case counts[Unknown] > 0 || !r.CoverageComplete:
		want = Unknown
	case counts[Pass] > 0:
		want = Pass
	}
	if r.Outcome != want || r.EvaluatedAt.Before(r.EvidenceGeneratedAt) {
		return nil, ErrInvalid
	}
	return body, nil
}

func validateSnapshot(r Result) error {
	if r.SchemaVersion != "1.2.0" {
		if r.EvaluatedPolicy != nil {
			return ErrInvalid
		}
		return nil
	}
	p := r.EvaluatedPolicy
	if p == nil || len(p.Rules) > 100 || policyprofile.Validate(*p) != nil || p.ID != r.ProfileID || p.Version != r.ProfileVersion || !policyprofile.ActiveAt(*p, r.EvaluatedAt) {
		return ErrInvalid
	}
	d, err := policyprofile.Digest(*p)
	if err != nil || d != r.ProfileDigest {
		return ErrInvalid
	}
	rules := map[string]policyprofile.Rule{}
	for _, rule := range p.Rules {
		rules[rule.ID] = rule
	}
	seen := map[string]bool{}
	for _, decision := range r.Decisions {
		rule, ok := rules[decision.RuleID]
		if !ok || decision.Reference != rule.Reference || decision.Requirement != rule.Requirement.Kind || decision.Minimum != rule.Requirement.Minimum || !reflect.DeepEqual(decision.AllowedValues, rule.Requirement.AllowedValues) || decision.Violation != p.Mode || decision.ViolationClass != rule.Violation {
			return ErrInvalid
		}
		seen[decision.RuleID] = true
	}
	if len(seen) != len(rules) {
		return ErrInvalid
	}
	return nil
}

func coherentDecision(d Decision) bool {
	switch d.Reason {
	case "MINIMUM_MET", "BELOW_MINIMUM":
		if d.Requirement != policyprofile.RequirementMinimumKeyBits && d.Requirement != policyprofile.RequirementMinimumKDFIterations && d.Requirement != policyprofile.RequirementMinimumTagBits {
			return false
		}
		if d.ObservedNumber == nil || d.Minimum <= 0 {
			return false
		}
		if d.Reason == "MINIMUM_MET" {
			return d.Outcome == Pass && *d.ObservedNumber >= d.Minimum
		}
		return d.Outcome == Fail && *d.ObservedNumber < d.Minimum
	case "PROTOCOL_ALLOWED", "PROTOCOL_NOT_ALLOWED":
		if d.Requirement != policyprofile.RequirementAllowedTLSVersions || len(d.AllowedValues) == 0 {
			return false
		}
		known := d.ObservedValue == "TLS1.0" || d.ObservedValue == "TLS1.1" || d.ObservedValue == "TLS1.2" || d.ObservedValue == "TLS1.3"
		if !known {
			return false
		}
		allowed := false
		for _, v := range d.AllowedValues {
			allowed = allowed || v == d.ObservedValue
		}
		if d.Reason == "PROTOCOL_ALLOWED" {
			return allowed && d.Outcome == Pass
		}
		return !allowed && d.Outcome == Fail
	case "OPERATION_OBSERVED":
		return d.Requirement == policyprofile.RequirementKnownOperationContext && d.Outcome == Pass && d.ObservedValue != "" && d.ObservedValue != "unknown"
	case "PROHIBITED_OBSERVATION":
		return d.Requirement == policyprofile.RequirementDeny && d.Outcome == Fail
	case "SELECTOR_MISMATCH":
		return d.Outcome == NotApplicable
	default:
		return d.Outcome == Unknown
	}
}

// MatchReport validates the association for locally collected scan results.
// The caller validates the base report schema. This does not authenticate files
// or prove a tenant approved the selected profile.
func MatchReport(r model.Report, p Result) error {
	if _, err := Marshal(p); err != nil {
		return err
	}
	if r.SchemaVersion != "1.5.0" || (p.SchemaVersion != "1.1.0" && p.SchemaVersion != "1.2.0") || p.Mode != "LOCAL_SCAN" || !p.EvidenceGeneratedAt.Equal(r.GeneratedAt) || !p.EvaluatedAt.Equal(r.GeneratedAt) {
		return ErrInvalid
	}
	if p.EvaluatedPolicy != nil && policyprofile.CheckCompatibility(*p.EvaluatedPolicy, policyprofile.CompatibilityInput{EngineVersion: r.ToolVersion, JobSchemaVersion: LocalScanContext, ReportSchemaVersion: r.SchemaVersion, RulesetDigest: p.RulesetDigest}) != nil {
		return ErrInvalid
	}
	body, err := json.Marshal(r)
	if err != nil {
		return ErrInvalid
	}
	digest, err := contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
	if err != nil || digest != p.EvidenceDigest {
		return ErrInvalid
	}
	if p.CoverageComplete != (r.Coverage.Complete() && len(r.Errors) == 0) {
		return ErrInvalid
	}
	findings := map[string]bool{}
	facts := map[string]model.Finding{}
	for _, f := range r.Findings {
		if findings[f.ID] {
			return ErrInvalid
		}
		findings[f.ID] = true
		facts[f.ID] = f
	}
	rules := map[string]int{}
	for _, d := range p.Decisions {
		if len(findings) == 0 {
			if d.FindingID != "" || d.Outcome != Unknown || d.Reason != "NO_OBSERVATIONS" {
				return ErrInvalid
			}
		} else if !findings[d.FindingID] {
			return ErrInvalid
		}
		if len(findings) > 0 {
			f := facts[d.FindingID]
			if d.PreviouslySuppressed != f.Suppressed {
				return ErrInvalid
			}
			if d.ObservedNumber != nil {
				if f.Parameters == nil {
					return ErrInvalid
				}
				n := 0
				switch d.Requirement {
				case policyprofile.RequirementMinimumKeyBits:
					n = f.Parameters.KeySizeBits
				case policyprofile.RequirementMinimumKDFIterations:
					n = f.Parameters.PBKDF2Iterations
				case policyprofile.RequirementMinimumTagBits:
					n = f.Parameters.AuthenticationTagBits
				default:
					return ErrInvalid
				}
				if n != *d.ObservedNumber {
					return ErrInvalid
				}
			}
			if d.ObservedValue != "" {
				if f.Parameters == nil {
					return ErrInvalid
				}
				v := ""
				switch d.Requirement {
				case policyprofile.RequirementKnownOperationContext:
					v = string(f.Parameters.Operation)
				case policyprofile.RequirementAllowedTLSVersions:
					v = strings.ReplaceAll(f.Parameters.ProtocolVersion, " ", "")
				default:
					return ErrInvalid
				}
				if v != d.ObservedValue {
					return ErrInvalid
				}
			}
		}
		rules[d.RuleID]++
	}
	for _, n := range rules {
		expected := len(findings)
		if expected == 0 {
			expected = 1
		}
		if n != expected {
			return ErrInvalid
		}
	}
	return nil
}
