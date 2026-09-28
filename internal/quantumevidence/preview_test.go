package quantumevidence

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
)

func TestScopedHybridEvidenceNeverApprovesWholeAsset(t *testing.T) {
	findings := []model.Finding{
		protocolFinding(),
		hybridFinding(),
		certificateFinding(),
	}
	r := previewReport("tls-endpoint", findings, model.Coverage{FilesDiscovered: 1, FilesScanned: 1})
	result, err := AnalyzeReport(t.Context(), reportBytes(t, r))
	if err != nil {
		t.Fatal(err)
	}
	if result.ReportedPQCStatus != model.Red || result.WholeAssetApproval != "NOT_GRANTED" || !result.Coverage.CollectorComplete || result.Coverage.SemanticCompleteness || result.Obligations[0].State != "OBSERVED_SCOPED" || result.Obligations[0].Algorithm != "X25519MLKEM768" || result.Obligations[1].State != "KNOWN_CLASSICAL_DEPENDENCY" {
		t.Fatalf("scoped key establishment was mistaken for whole-asset readiness: %+v", result)
	}
	encoded, err := Marshal(result)
	if err != nil || !strings.Contains(string(encoded), `"whole_asset_approval": "NOT_GRANTED"`) || strings.Contains(string(encoded), "BEGIN PRIVATE KEY") {
		t.Fatal("preview failed its strict, minimized output contract", err)
	}
	for _, changed := range []func(*Result){
		func(value *Result) { value.WholeAssetApproval = "GRANTED" },
		func(value *Result) { value.ReportedPQCStatus = model.Green },
		func(value *Result) { value.Obligations[0].State = "APPROVED" },
	} {
		clone := result
		clone.Obligations = append([]Obligation(nil), result.Obligations...)
		changed(&clone)
		if _, err := Marshal(clone); !errors.Is(err, ErrInvalid) {
			t.Fatal("forged preview approval passed output schema", err)
		}
	}
}

func TestSourceMentionsAndUncertainHandshakeCannotBecomeProof(t *testing.T) {
	source := model.Finding{ID: "source-mlkem", RuleID: "ml-kem", RuleVersion: "1.7.0", Scanner: "repository", Category: "post-quantum", Algorithm: "ML-KEM", Confidence: "HIGH", Detector: "go-ast-v3", EvidenceKind: "code", Location: model.Location{File: "private/path/PQC-CANARY"}, Evidence: "PQC-CANARY"}
	repository := previewReport("repository", []model.Finding{source}, model.Coverage{FilesDiscovered: 1, FilesScanned: 1})
	got, err := AnalyzeReport(t.Context(), reportBytes(t, repository))
	if err != nil || got.SourceOnlyPQCCandidates != 1 || got.Obligations[0].State != "UNKNOWN" || got.Obligations[0].Reason != "REPOSITORY_SOURCE_NOT_RUNTIME_PROOF" || got.WholeAssetApproval != "NOT_GRANTED" {
		t.Fatal("source mention became quantum proof", err, got)
	}
	serialized, err := Marshal(got)
	if err != nil || strings.Contains(string(serialized), "PQC-CANARY") || strings.Contains(string(serialized), "private/path") {
		t.Fatal("preview copied source evidence or location", err)
	}
	for name, change := range map[string]func(*model.Report){
		"algorithm substring": func(r *model.Report) { r.Findings[1].Algorithm = "X25519MLKEM768-extra" },
		"wrong semantic fact": func(r *model.Report) { r.Findings[1].SemanticFacts = []string{"negotiated-group=X25519"} },
		"conflicting semantic facts": func(r *model.Report) {
			r.Findings[1].SemanticFacts = append(r.Findings[1].SemanticFacts, "negotiated-group=X25519")
		},
		"low operation confidence": func(r *model.Report) { r.Findings[1].Parameters.OperationConfidence = "MEDIUM" },
		"weak group assessment": func(r *model.Report) {
			r.Findings[1].Classical = &model.ClassicalAssessment{Status: model.Red, Reason: "Synthetic weak group"}
		},
		"wrong protocol": func(r *model.Report) { r.Findings[0].Algorithm = "TLS 1.2" },
		"weak protocol assessment": func(r *model.Report) {
			r.Findings[0].Classical = &model.ClassicalAssessment{Status: model.Red, Reason: "Synthetic weak protocol"}
		},
		"incomplete coverage": func(r *model.Report) { r.Coverage.FilesFailed = 1 },
		"suppressed hybrid":   func(r *model.Report) { r.Findings[1].Suppressed = true },
		"duplicate exchange": func(r *model.Report) {
			copy := r.Findings[1]
			copy.ID = "other-exchange"
			r.Findings = append(r.Findings, copy)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := previewReport("tls-endpoint", []model.Finding{protocolFinding(), hybridFinding(), certificateFinding()}, model.Coverage{FilesDiscovered: 1, FilesScanned: 1})
			change(&r)
			// Recompute the built-in v2 decision to model a valid new report,
			// rather than relying on a tampered, invalid status.
			r = previewReport("tls-endpoint", r.Findings, r.Coverage)
			got, err := AnalyzeReport(t.Context(), reportBytes(t, r))
			if err != nil || got.Obligations[0].State == "OBSERVED_SCOPED" || got.WholeAssetApproval != "NOT_GRANTED" {
				t.Fatal("unqualified handshake became proof", err, got)
			}
		})
	}
}

func TestKnownClassicalKeyExchangeWinsOverHybrid(t *testing.T) {
	classical := hybridFinding()
	classical.ID = "classical-exchange"
	classical.Algorithm = "X25519"
	classical.Category = "asymmetric"
	classical.QuantumRisk = true
	classical.SemanticFacts = []string{"negotiated-group=X25519"}
	classical.Parameters.KeyEstablishmentGroup = "X25519"
	r := previewReport("tls-endpoint", []model.Finding{protocolFinding(), hybridFinding(), classical}, model.Coverage{FilesDiscovered: 1, FilesScanned: 1})
	got, err := AnalyzeReport(t.Context(), reportBytes(t, r))
	if err != nil || got.Obligations[0].State != "KNOWN_CLASSICAL_DEPENDENCY" || got.ReportedPQCStatus != model.Red {
		t.Fatal("known vulnerable exchange was diluted", err, got)
	}
}

func TestOnlyReviewedExactHybridGroupsAreScoped(t *testing.T) {
	for _, group := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "OtherMLKEM768"} {
		t.Run(group, func(t *testing.T) {
			finding := hybridFinding()
			finding.Algorithm = group
			finding.Parameters.KeyEstablishmentGroup = group
			finding.SemanticFacts = []string{"negotiated-group=" + group}
			r := previewReport("tls-endpoint", []model.Finding{protocolFinding(), finding}, model.Coverage{FilesDiscovered: 1, FilesScanned: 1})
			got, err := AnalyzeReport(t.Context(), reportBytes(t, r))
			if err != nil {
				t.Fatal(err)
			}
			want := "OBSERVED_SCOPED"
			if group == "OtherMLKEM768" {
				want = "UNKNOWN"
			}
			if got.Obligations[0].State != want || got.WholeAssetApproval != "NOT_GRANTED" {
				t.Fatal("group allowlist mismatch", got)
			}
		})
	}
}

func TestInvalidReportAndCancellationClose(t *testing.T) {
	r := previewReport("tls-endpoint", []model.Finding{protocolFinding(), hybridFinding()}, model.Coverage{FilesDiscovered: 1, FilesScanned: 1})
	data := reportBytes(t, r)
	var changed map[string]any
	if json.Unmarshal(data, &changed) != nil {
		t.Fatal("decode fixture")
	}
	changed["readiness_status"] = "GREEN"
	tampered, _ := json.Marshal(changed)
	if _, err := AnalyzeReport(t.Context(), tampered); !errors.Is(err, ErrInvalid) {
		t.Fatal("forged GREEN report was accepted", err)
	}
	r.Findings[1].ID = r.Findings[0].ID
	if _, err := AnalyzeReport(t.Context(), reportBytes(t, r)); !errors.Is(err, ErrInvalid) {
		t.Fatal("duplicate finding identity was accepted", err)
	}
	if _, err := AnalyzeReport(t.Context(), []byte(`{"private_key":"sensitive"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatal("unrecognized input was accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := AnalyzeReport(ctx, data); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was ignored", err)
	}
	if _, err := AnalyzeReport(t.Context(), make([]byte, 8<<20+1)); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversized report was accepted", err)
	}
}

func previewReport(assetType string, findings []model.Finding, coverage model.Coverage) model.Report {
	generated := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	annotated := policy.Annotate(findings)
	counts := map[model.Status]int{model.Red: 0, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	for _, f := range annotated {
		if !f.Suppressed {
			counts[f.Status]++
		}
	}
	a := policy.Overall(annotated, coverage, 0)
	return model.Report{SchemaVersion: "1.5.0", ToolVersion: "test", GeneratedAt: generated, Target: "example.com:443", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: assetType, LastScanned: generated}, Status: policy.Evaluate(annotated, coverage, 0), Assessment: &a, Summary: counts, Findings: annotated, CBOM: []model.Component{}, Coverage: coverage}
}

func reportBytes(t *testing.T, r model.Report) []byte {
	t.Helper()
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func protocolFinding() model.Finding {
	return model.Finding{ID: "protocol", RuleID: "tls-protocol", RuleVersion: "1.0.0", Scanner: "tls", Category: "protocol", Algorithm: "TLS 1.3", Confidence: "HIGH", Detector: "tls-handshake-v1", EvidenceKind: "public-metadata", Location: model.Location{File: "example.com:443"}, SemanticFacts: []string{"negotiated-protocol=TLS 1.3"}, Parameters: &model.CryptographicParameters{ProtocolVersion: "TLS 1.3", Operation: model.OperationTransportProtection, OperationConfidence: "HIGH"}}
}

func hybridFinding() model.Finding {
	return model.Finding{ID: "hybrid", RuleID: "tls-key-exchange", RuleVersion: "1.0.0", Scanner: "tls", Category: "post-quantum", Algorithm: "X25519MLKEM768", Confidence: "HIGH", Detector: "tls-handshake-v1", EvidenceKind: "public-metadata", Location: model.Location{File: "example.com:443"}, SemanticFacts: []string{"negotiated-group=X25519MLKEM768"}, Parameters: &model.CryptographicParameters{KeyEstablishmentGroup: "X25519MLKEM768", Operation: model.OperationKeyEstablishment, OperationConfidence: "HIGH"}}
}

func certificateFinding() model.Finding {
	return model.Finding{ID: "certificate", RuleID: "tls-peer-certificate", RuleVersion: "1.0.0", Scanner: "tls", Category: "certificate", Algorithm: "RSA", QuantumRisk: true, Confidence: "HIGH", Detector: "tls-handshake-v1", EvidenceKind: "public-metadata", Location: model.Location{File: "example.com:443"}}
}
