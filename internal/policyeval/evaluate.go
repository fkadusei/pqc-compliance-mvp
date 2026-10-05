// Package policyeval evaluates a bounded requirement vocabulary against a fixed
// normalized report. It neither activates policy nor changes cryptographic posture.
package policyeval

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/policyresult"
	"github.com/example/pqcscan/internal/report"
)

const Version = "requirement-evaluator-v1"
const LocalJobContext = "local-preview-v1"
const MaxReportBytes = 8 << 20
const MaxPairs = 25000

type Outcome = policyresult.Outcome

const (
	Pass          = policyresult.Pass
	Fail          = policyresult.Fail
	Unknown       = policyresult.Unknown
	NotApplicable = policyresult.NotApplicable
)

type Decision = policyresult.Decision
type Result = policyresult.Result

var ErrInvalid = errors.New("policy evaluation input is invalid or incompatible")
var ErrUnsupported = errors.New("policy contains a requirement not supported by this evaluator")

type Request struct {
	Profile               policyprofile.Profile
	ExpectedProfileDigest string
	Report                model.Report
	At                    time.Time
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)

func Evaluate(ctx context.Context, req Request) (Result, error) {
	return evaluate(ctx, req, LocalJobContext, "")
}

// PreflightHosted rejects unsupported or incompatible registered policy before
// acquiring target content. It does not create a scan decision.
func PreflightHosted(ctx context.Context, p policyprofile.Profile, digest, engineVersion, jobVersion, rulesetDigest string, at time.Time) error {
	if jobVersion == "1.2.0" {
		if ctx.Err() != nil || at.IsZero() || at.Location() != time.UTC || rulesetDigest == "" || ValidateExecutableProfile(p) != nil || !policyprofile.ActiveAt(p, at) || policyprofile.VerifyDigest(p, digest) != nil || policyprofile.CheckCompatibility(p, policyprofile.CompatibilityInput{EngineVersion: engineVersion, JobSchemaVersion: jobVersion, ReportSchemaVersion: "1.6.0", RulesetDigest: rulesetDigest}) != nil {
			return ErrInvalid
		}
		return nil
	}
	r := emptyCompilationReport(engineVersion, at)
	_, err := evaluate(ctx, Request{Profile: p, ExpectedProfileDigest: digest, Report: r, At: at}, jobVersion, rulesetDigest)
	return err
}

// EvaluateHosted evaluates the exact lease-selected profile over the completed
// report. The receiver independently recomputes it before acceptance.
func EvaluateHosted(ctx context.Context, req Request, jobVersion, rulesetDigest, rulesetVersion string) (Result, error) {
	validReport := (jobVersion == "1.1.0" && req.Report.SchemaVersion == "1.5.0") || (jobVersion == "1.2.0" && req.Report.SchemaVersion == "1.6.0")
	if !validReport || rulesetDigest == "" || rulesetVersion == "" || !req.At.Equal(req.Report.GeneratedAt) {
		return Result{}, ErrInvalid
	}
	out, err := evaluate(ctx, req, jobVersion, rulesetDigest)
	if err != nil {
		return Result{}, err
	}
	out.SchemaVersion = "1.3.0"
	out.Mode = "HOSTED_SCAN"
	out.EvidenceTrust = "LEASE_BOUND_NATIVE_SCAN"
	out.SelectionAuthority = "AUTHENTICATED_JOB_LEASE"
	out.Scope = "Selected requirements over lease-bound native observations only; not cryptographic readiness or policy activation."
	out.RulesetDigest = rulesetDigest
	out.RulesetVersion = rulesetVersion
	if _, err := policyresult.Marshal(out); err != nil {
		return Result{}, ErrInvalid
	}
	return out, nil
}

// ValidateExecutableProfile is the deterministic executable-vocabulary gate used
// before a governed job is queued and again before a target is acquired.
func ValidateExecutableProfile(p policyprofile.Profile) error {
	if policyprofile.Validate(p) != nil || len(p.Rules) > 100 {
		return ErrInvalid
	}
	for _, rule := range p.Rules {
		switch rule.Requirement.Kind {
		case policyprofile.RequirementDeny, policyprofile.RequirementMinimumKeyBits, policyprofile.RequirementMinimumKDFIterations, policyprofile.RequirementMinimumTagBits, policyprofile.RequirementAllowedTLSVersions, policyprofile.RequirementKnownOperationContext:
		default:
			return ErrUnsupported
		}
		if rule.Requirement.Kind == policyprofile.RequirementAllowedTLSVersions {
			for _, v := range rule.Requirement.AllowedValues {
				if v != "TLS1.2" && v != "TLS1.3" {
					return ErrUnsupported
				}
			}
		}
	}
	return nil
}

func evaluate(ctx context.Context, req Request, jobContext, rulesetDigest string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	p, r := req.Profile, req.Report
	validReport := r.SchemaVersion == "1.5.0" || (r.SchemaVersion == "1.6.0" && (jobContext == "1.1.0" || jobContext == "1.2.0"))
	if req.At.IsZero() || req.At.Location() != time.UTC || req.At.Before(r.GeneratedAt) || !validReport || len(p.Rules) > 100 || len(r.Findings) > 10000 {
		return Result{}, ErrInvalid
	}
	if err := ValidateExecutableProfile(p); err != nil {
		return Result{}, err
	}
	if !policyprofile.ActiveAt(p, req.At) {
		return Result{}, ErrInvalid
	}
	// A saved report does not prove its job schema or ruleset digest. Profiles
	// restricting those cannot be evaluated by this local evidence contract.
	if (len(p.Compatibility.RulesetDigests) > 0 && rulesetDigest == "") || policyprofile.CheckCompatibility(p, policyprofile.CompatibilityInput{EngineVersion: r.ToolVersion, JobSchemaVersion: jobContext, ReportSchemaVersion: r.SchemaVersion, RulesetDigest: rulesetDigest}) != nil {
		return Result{}, ErrInvalid
	}
	digest, err := policyprofile.Digest(p)
	if jobContext == "1.1.0" || jobContext == "1.2.0" {
		if policyprofile.VerifyDigest(p, req.ExpectedProfileDigest) != nil {
			return Result{}, ErrInvalid
		}
		digest = req.ExpectedProfileDigest
	} else if err != nil || req.ExpectedProfileDigest != digest {
		return Result{}, ErrInvalid
	}
	pairs := len(p.Rules) * len(r.Findings)
	if pairs > MaxPairs {
		return Result{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !idPattern.MatchString(f.ID) || seen[f.ID] {
			return Result{}, ErrInvalid
		}
		seen[f.ID] = true
		if f.Parameters != nil && f.Parameters.Validate() != nil {
			return Result{}, ErrInvalid
		}
	}
	body, err := json.Marshal(r)
	if err != nil || len(body) > MaxReportBytes {
		return Result{}, ErrInvalid
	}
	if report.ValidateJSON(body) != nil {
		return Result{}, ErrInvalid
	}
	identity, err := contentdigest.Compute(body, contentdigest.DefaultAlgorithm)
	if err != nil {
		return Result{}, ErrInvalid
	}
	out := Result{Scope: "Selected requirements over recorded observations only; not cryptographic readiness, signature verification or policy activation.", SchemaVersion: "1.0.0", EvaluatorVersion: Version, Mode: "LOCAL_PREVIEW", EvidenceTrust: "LOCAL_REPORT_NOT_SIGNATURE_VERIFIED", ProfileID: p.ID, ProfileVersion: p.Version, ProfileDigest: digest, EvidenceDigest: identity, EvidenceGeneratedAt: r.GeneratedAt, EvaluatedAt: req.At, CoverageComplete: r.Coverage.Complete() && len(r.Errors) == 0, Summary: map[Outcome]int{Pass: 0, Fail: 0, Unknown: 0, NotApplicable: 0}, Decisions: []Decision{}}
	for _, rule := range p.Rules {
		if len(r.Findings) == 0 {
			out.Decisions = append(out.Decisions, Decision{Reference: rule.Reference, RuleID: rule.ID, Requirement: rule.Requirement.Kind, Minimum: rule.Requirement.Minimum, AllowedValues: append([]string(nil), rule.Requirement.AllowedValues...), Outcome: Unknown, Reason: "NO_OBSERVATIONS", Violation: p.Mode, ViolationClass: rule.Violation})
			out.Summary[Unknown]++
			continue
		}
		for _, f := range r.Findings {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
			d := Decision{Reference: rule.Reference, AllowedValues: append([]string(nil), rule.Requirement.AllowedValues...), RuleID: rule.ID, FindingID: f.ID, Requirement: rule.Requirement.Kind, Minimum: rule.Requirement.Minimum, Violation: p.Mode, ViolationClass: rule.Violation, PreviouslySuppressed: f.Suppressed}
			matched, missing := matches(rule.Selector, r.Asset.Type, f)
			switch {
			case !matched:
				d.Outcome, d.Reason = NotApplicable, "SELECTOR_MISMATCH"
			case missing:
				d.Outcome, d.Reason = Unknown, "SELECTOR_EVIDENCE_MISSING"
			default:
				d.Outcome, d.Reason, d.ObservedNumber, d.ObservedValue = check(rule.Requirement, f)
			}
			out.Summary[d.Outcome]++
			out.Decisions = append(out.Decisions, d)
		}
	}
	switch {
	case out.Summary[Fail] > 0:
		out.Outcome = Fail
	case out.Summary[Unknown] > 0 || !out.CoverageComplete:
		out.Outcome = Unknown
	case out.Summary[Pass] > 0:
		out.Outcome = Pass
	default:
		out.Outcome = NotApplicable
	}
	return out, nil
}

func has(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// OR within a selector dimension; AND between dimensions. A known mismatch
// proves non-applicability; otherwise missing evidence is UNKNOWN, never a match.
func matches(s policyprofile.Selector, asset string, f model.Finding) (bool, bool) {
	missing := false
	for _, pair := range []struct {
		set   []string
		value string
	}{{s.AssetTypes, asset}, {s.ScannerIDs, f.Scanner}, {s.CryptoRules, f.RuleID}, {s.Algorithms, f.Algorithm}} {
		if len(pair.set) == 0 {
			continue
		}
		if pair.value == "" {
			missing = true
			continue
		}
		if !has(pair.set, pair.value) {
			return false, false
		}
	}
	if len(s.Operations) > 0 {
		if f.Parameters == nil || f.Parameters.Operation == "" || f.Parameters.Operation == model.OperationUnknown || f.Parameters.OperationConfidence != "HIGH" {
			missing = true
		} else {
			found := false
			for _, op := range s.Operations {
				if op == f.Parameters.Operation {
					found = true
				}
			}
			if !found {
				return false, false
			}
		}
	}
	return true, missing
}

func check(q policyprofile.Requirement, f model.Finding) (Outcome, string, *int, string) {
	if q.Kind == policyprofile.RequirementDeny {
		return Fail, "PROHIBITED_OBSERVATION", nil, ""
	}
	if f.RuleID == cryptodb.OpenSSLRSASourceRule {
		return Unknown, "SOURCE_REQUEST_ONLY", nil, ""
	}
	if f.RuleID == cryptodb.JavaScriptWebCryptoRule {
		return Unknown, "SOURCE_REQUEST_ONLY", nil, ""
	}
	p := f.Parameters
	if p == nil {
		return Unknown, "PARAMETER_EVIDENCE_MISSING", nil, ""
	}
	if f.Use == "factory-observation" || f.Use == "signing-factory-observation" || f.Use == "verification-factory-observation" || f.Use == "invalid-factory-observation" || f.Use == "unresolved-operation-observation" || f.Use == "key-generation-request" && q.Kind != policyprofile.RequirementKnownOperationContext {
		return Unknown, "CONSTRUCTION_ONLY", nil, ""
	}
	if q.Kind == policyprofile.RequirementKnownOperationContext {
		if p.Operation == "" || p.Operation == model.OperationUnknown || p.OperationConfidence != "HIGH" {
			return Unknown, "OPERATION_EVIDENCE_MISSING", nil, ""
		}
		return Pass, "OPERATION_OBSERVED", nil, string(p.Operation)
	}
	if q.Kind == policyprofile.RequirementAllowedTLSVersions {
		if f.RuleID != "tls-protocol" && f.RuleID != "legacy-tls" {
			return Unknown, "REQUIREMENT_CONTEXT_UNSUPPORTED", nil, ""
		}
		if p.ProtocolVersion == "" {
			return Unknown, "PROTOCOL_EVIDENCE_MISSING", nil, ""
		}
		v := strings.ReplaceAll(p.ProtocolVersion, " ", "")
		if v != "TLS1.0" && v != "TLS1.1" && v != "TLS1.2" && v != "TLS1.3" {
			return Unknown, "PROTOCOL_UNSUPPORTED", nil, ""
		}
		if has(q.AllowedValues, v) {
			return Pass, "PROTOCOL_ALLOWED", nil, v
		}
		return Fail, "PROTOCOL_NOT_ALLOWED", nil, v
	}
	var n int
	switch q.Kind {
	case policyprofile.RequirementMinimumKeyBits:
		if !has([]string{"rsa", "ecc", "dsa", "diffie-hellman", "aes-block", "aes-gcm", "aes-cbc", "aes-ecb", "x509-public-key", "tls-peer-certificate"}, f.RuleID) {
			return Unknown, "REQUIREMENT_CONTEXT_UNSUPPORTED", nil, ""
		}
		n = p.KeySizeBits
	case policyprofile.RequirementMinimumKDFIterations:
		if f.RuleID != "pbkdf2" && f.RuleID != "csharp-pbkdf2" {
			return Unknown, "REQUIREMENT_CONTEXT_UNSUPPORTED", nil, ""
		}
		n = p.PBKDF2Iterations
	case policyprofile.RequirementMinimumTagBits:
		if !has([]string{"aes-gcm", "gcm-block", "hmac"}, f.RuleID) {
			return Unknown, "REQUIREMENT_CONTEXT_UNSUPPORTED", nil, ""
		}
		n = p.AuthenticationTagBits
	}
	if n == 0 {
		return Unknown, "PARAMETER_EVIDENCE_MISSING", nil, ""
	}
	if n < q.Minimum {
		return Fail, "BELOW_MINIMUM", &n, ""
	}
	return Pass, "MINIMUM_MET", &n, ""
}
