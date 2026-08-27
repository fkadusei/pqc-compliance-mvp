package report

import (
	"bytes"
	"encoding/json"
	"github.com/example/pqcscan/internal/model"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestReportSchemaValidation(t *testing.T) {
	report := model.Report{SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "/tmp/repo", Asset: model.Asset{ID: "repo", Name: "Repo", Type: "repository"}, Status: model.Gray, Summary: map[model.Status]int{model.Gray: 0}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(b); err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON([]byte(`{"schema_version":"1.4.0"}`)); err == nil {
		t.Fatal("invalid report unexpectedly passed schema")
	}
}

func TestDocumentedSchemaMatchesEmbedded(t *testing.T) {
	docs, err := os.ReadFile("../../docs/schema/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if json.Unmarshal(schemaBytes, &a) != nil || json.Unmarshal(docs, &b) != nil {
		t.Fatal("invalid schema JSON")
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("documented and embedded report schemas differ")
	}
}

func TestGroupedFindingLocationsValidate(t *testing.T) {
	report := model.Report{
		SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "/tmp/repo",
		Asset: model.Asset{ID: "repo", Name: "Repo", Type: "repository"}, Status: model.Red,
		Summary: map[model.Status]int{model.Red: 1}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
		Findings: []model.Finding{{ID: "f1", RuleID: "rsa", RuleVersion: "1", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "a.go", Line: 3}, Locations: []model.Location{{File: "a.go", Line: 3}, {File: "a.go", Line: 4}}}},
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(b); err != nil {
		t.Fatal(err)
	}
}

func TestClassicalAndStandardsPostureValidate(t *testing.T) {
	report := model.Report{
		SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "/tmp/repo",
		Asset: model.Asset{ID: "repo", Name: "Repo", Type: "repository"}, Status: model.Red,
		Classical: &model.ClassicalPosture{Status: model.Green, Conclusion: "Classical minimum met.", Summary: map[model.Status]int{model.Green: 1}},
		Standards: &model.StandardsPosture{Profile: "NIST", Version: "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0", Status: model.Green, Conclusion: "Acceptable.", Summary: map[model.ComplianceStatus]int{model.ComplianceAcceptable: 1}},
		Summary:   map[model.Status]int{model.Red: 1}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
		Findings: []model.Finding{{ID: "f1", RuleID: "rsa", RuleVersion: "1.5.0", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "a.go", Line: 3}, Classical: &model.ClassicalAssessment{Status: model.Green, Reason: "RSA-2048 meets the minimum.", StrengthBits: 112, Operation: model.OperationVerification, OperationConfidence: "HIGH"}, Standards: []model.StandardAssessment{{Profile: "NIST", Version: "SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0", Status: model.ComplianceAcceptable, Reference: "NIST FIPS 186-5", Reason: "Accepted size."}}}},
	}
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSON(body); err != nil {
		t.Fatal(err)
	}
	invalid := bytes.Replace(body, []byte(`"operation":"verification"`), []byte(`"operation":"execute-target-code"`), 1)
	if err := ValidateJSON(invalid); err == nil {
		t.Fatal("unbounded operation value unexpectedly passed schema")
	}
}

func TestTypedCryptographicParametersValidate(t *testing.T) {
	report := model.Report{SchemaVersion: "1.4.0", ToolVersion: "test", GeneratedAt: time.Now().UTC(), Target: "/tmp/repo",
		Asset: model.Asset{ID: "repo", Name: "Repo", Type: "repository"}, Status: model.Red,
		Summary: map[model.Status]int{model.Red: 1}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
		Findings: []model.Finding{{ID: "f1", RuleID: "rsa", RuleVersion: "1.5.0", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true,
			Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "a.go", Line: 3},
			Parameters: &model.CryptographicParameters{KeySizeBits: 3072, EstimatedSecurityStrengthBits: 128, Padding: "PSS", Digest: "SHA-256", Operation: model.OperationSigning, OperationConfidence: "HIGH"}}}}
	body, err := json.Marshal(report)
	if err != nil || ValidateJSON(body) != nil {
		t.Fatalf("valid parameter report: marshal=%v validation=%v", err, ValidateJSON(body))
	}
	invalid := bytes.Replace(body, []byte(`"key_size_bits":3072`), []byte(`"key_size_bits":999999`), 1)
	if ValidateJSON(invalid) == nil {
		t.Fatal("unbounded key size unexpectedly passed schema")
	}
}
