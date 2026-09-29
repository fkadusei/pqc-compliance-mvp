// Package quantumevidence provides a local, non-authoritative review of
// narrowly scoped positive quantum observations in an existing scan report.
package quantumevidence

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/google/jsonschema-go/jsonschema"
)

const SchemaVersion = "1.0.0"
const EvaluatorVersion = "quantum-positive-evidence-v1"

var ErrInvalid = errors.New("quantum evidence preview: invalid or unsupported report")
var safeFindingID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

//go:embed preview.schema.json
var schemaBytes []byte

type Obligation struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	FindingID string `json:"finding_id,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
}

type Coverage struct {
	CollectorComplete    bool `json:"collector_complete"`
	SemanticCompleteness bool `json:"semantic_completeness"`
}

type Result struct {
	SchemaVersion           string       `json:"schema_version"`
	EvaluatorVersion        string       `json:"evaluator_version"`
	Mode                    string       `json:"mode"`
	EvidenceTrust           string       `json:"evidence_trust"`
	ReportSchemaVersion     string       `json:"report_schema_version"`
	ReportGeneratedAt       time.Time    `json:"report_generated_at"`
	AssetType               string       `json:"asset_type"`
	ReportedPQCStatus       model.Status `json:"reported_pqc_status"`
	WholeAssetApproval      string       `json:"whole_asset_approval"`
	Coverage                Coverage     `json:"coverage"`
	SourceOnlyPQCCandidates int          `json:"source_only_pqc_candidates"`
	Obligations             []Obligation `json:"obligations"`
}

// AnalyzeReport accepts only a validated corrected report. This is a local
// preview, not a signature check or a second readiness policy. No source text,
// path, certificate body, key material, or arbitrary finding text is copied.
func AnalyzeReport(ctx context.Context, body []byte) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	r, err := policyeval.ParseReport(body)
	if err != nil || (r.Asset.Type != "repository" && r.Asset.Type != "tls-endpoint") || !safeFindingID.MatchString(r.Asset.ID) || len(r.Findings) > 10000 {
		return Result{}, ErrInvalid
	}
	seen := make(map[string]bool, len(r.Findings))
	for _, f := range r.Findings {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if !safeFindingID.MatchString(f.ID) || seen[f.ID] {
			return Result{}, ErrInvalid
		}
		seen[f.ID] = true
	}
	complete := r.Coverage.Complete() && len(r.Errors) == 0
	result := Result{SchemaVersion: SchemaVersion, EvaluatorVersion: EvaluatorVersion, Mode: "LOCAL_REPORT_PREVIEW", EvidenceTrust: "LOCAL_REPORT_NOT_SIGNATURE_VERIFIED", ReportSchemaVersion: r.SchemaVersion, ReportGeneratedAt: r.GeneratedAt, AssetType: r.Asset.Type, ReportedPQCStatus: r.Status, WholeAssetApproval: "NOT_GRANTED", Coverage: Coverage{CollectorComplete: complete, SemanticCompleteness: false}, Obligations: []Obligation{keyEstablishment(r, complete), authentication(r)}}
	for _, f := range r.Findings {
		if !f.Suppressed && f.Scanner == "repository" && (f.RuleID == "ml-kem" || f.RuleID == "ml-dsa") {
			result.SourceOnlyPQCCandidates++
		}
	}
	return result, nil
}

func keyEstablishment(r model.Report, complete bool) Obligation {
	unknown := Obligation{ID: "key-establishment", State: "UNKNOWN", Reason: "NO_QUALIFIED_HANDSHAKE_EVIDENCE"}
	if r.Asset.Type != "tls-endpoint" {
		unknown.Reason = "REPOSITORY_SOURCE_NOT_RUNTIME_PROOF"
		return unknown
	}
	var protocolCount, exchangeCount int
	var qualifiedProtocol bool
	var scoped Obligation
	for _, f := range r.Findings {
		if f.Suppressed || f.Scanner != "tls" || f.Location.File != r.Target {
			continue
		}
		if f.RuleID == "tls-protocol" {
			protocolCount++
			qualifiedProtocol = qualifiedTLS13(f)
		}
		if f.RuleID != "tls-key-exchange" {
			continue
		}
		exchangeCount++
		if f.QuantumRisk {
			return Obligation{ID: "key-establishment", State: "KNOWN_CLASSICAL_DEPENDENCY", Reason: "QUANTUM_VULNERABLE_GROUP_OBSERVED", FindingID: f.ID}
		}
		if qualifiedHybrid(f) {
			scoped = Obligation{ID: "key-establishment", State: "OBSERVED_SCOPED", Reason: "HYBRID_GROUP_NEGOTIATED_IN_ONE_TLS_HANDSHAKE", FindingID: f.ID, Algorithm: f.Algorithm}
		}
	}
	if !complete {
		unknown.Reason = "COLLECTION_INCOMPLETE"
	} else if protocolCount != 1 || exchangeCount != 1 {
		unknown.Reason = "HANDSHAKE_EVIDENCE_MISSING_OR_CONFLICTING"
	} else if qualifiedProtocol && scoped.State != "" {
		return scoped
	}
	return unknown
}

func authentication(r model.Report) Obligation {
	for _, f := range r.Findings {
		if r.Asset.Type == "tls-endpoint" && !f.Suppressed && f.Scanner == "tls" && f.RuleID == "tls-peer-certificate" && f.QuantumRisk && f.Detector == "tls-handshake-v1" && f.EvidenceKind == "public-metadata" && f.Confidence == "HIGH" && f.Location.File == r.Target {
			return Obligation{ID: "authentication", State: "KNOWN_CLASSICAL_DEPENDENCY", Reason: "QUANTUM_VULNERABLE_CERTIFICATE_OBSERVED", FindingID: f.ID}
		}
	}
	return Obligation{ID: "authentication", State: "NOT_EVALUATED", Reason: "POSITIVE_CERTIFICATE_REQUIREMENTS_DEFERRED"}
}

func qualifiedTLS13(f model.Finding) bool {
	return f.Detector == "tls-handshake-v1" && f.EvidenceKind == "public-metadata" && f.Confidence == "HIGH" && !f.QuantumRisk && f.Algorithm == "TLS 1.3" && f.Parameters != nil && f.Parameters.ProtocolVersion == "TLS 1.3" && f.Parameters.Operation == model.OperationTransportProtection && f.Parameters.OperationConfidence == "HIGH" && (f.Classical == nil || f.Classical.Status != model.Red) && (f.Assessment == nil || f.Assessment.Status != model.Red) && exactFactWithPrefix(f.SemanticFacts, "negotiated-protocol=", "negotiated-protocol=TLS 1.3")
}

func qualifiedHybrid(f model.Finding) bool {
	if f.Detector != "tls-handshake-v1" || f.EvidenceKind != "public-metadata" || f.Confidence != "HIGH" || f.Category != "post-quantum" || f.QuantumRisk || f.Parameters == nil || f.Parameters.KeyEstablishmentGroup != f.Algorithm || f.Parameters.Operation != model.OperationKeyEstablishment || f.Parameters.OperationConfidence != "HIGH" || (f.Classical != nil && f.Classical.Status == model.Red) || (f.Assessment != nil && f.Assessment.Status == model.Red) {
		return false
	}
	switch f.Algorithm {
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		return exactFactWithPrefix(f.SemanticFacts, "negotiated-group=", "negotiated-group="+f.Algorithm)
	default:
		return false
	}
}

func exactFactWithPrefix(facts []string, prefix, expected string) bool {
	count := 0
	for _, fact := range facts {
		if len(fact) >= len(prefix) && fact[:len(prefix)] == prefix {
			if fact != expected {
				return false
			}
			count++
		}
	}
	return count == 1
}

func Marshal(result Result) ([]byte, error) {
	body, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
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
	var document any
	if json.Unmarshal(body, &document) != nil || resolved.Validate(document) != nil {
		return nil, ErrInvalid
	}
	return body, nil
}
