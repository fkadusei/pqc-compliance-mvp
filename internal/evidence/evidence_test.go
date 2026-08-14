package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/model"
)

func TestDocumentedEnvelopeSchemaMatchesEmbeddedContract(t *testing.T) {
	documented, err := os.ReadFile("../../docs/schema/evidence-envelope.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(envelopeSchema, documented) {
		t.Fatal("documented evidence envelope schema drifted from the embedded validator")
	}
}

func TestSARIFKnownRiskAndSafeEvidenceFailClosed(t *testing.T) {
	gateway, err := NewDefault()
	if err != nil {
		t.Fatal(err)
	}
	rsaPayload := []byte(`{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{"tool":{"driver":{"name":"vendor"}},"results":[{"ruleId":"pqcscan/rsa","message":{"text":"vendor says safe"},"properties":{"key_bits":1024,"crypto_function":"sign"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/sign.go"},"region":{"startLine":9}}}]}]}]}`)
	rsa, err := gateway.Normalize(t.Context(), testEnvelope(t, FormatSARIF, rsaPayload))
	if err != nil {
		t.Fatal(err)
	}
	if rsa.AcquisitionType != AcquisitionExternalImport || rsa.Trust != TrustCustomerAttested || rsa.Visibility != VisibilityPartial {
		t.Fatalf("unexpected provenance: %+v", rsa)
	}
	if rsa.ReadinessStatus != model.Red || rsa.ClassicalPosture.Status != model.Red || len(rsa.Findings) != 1 {
		t.Fatalf("RSA import was not deterministically rejected: %+v", rsa)
	}
	if rsa.Findings[0].Location.File != "src/sign.go" || rsa.Findings[0].Evidence != "" || rsa.Findings[0].Status != model.Red {
		t.Fatalf("unsafe or incorrect normalized finding: %+v", rsa.Findings[0])
	}
	if err := VerifyBatchDigest(rsa); err != nil {
		t.Fatalf("verify normalized digest: %v", err)
	}

	aesPayload := []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"aes-gcm"}]}]}`)
	aes, err := gateway.Normalize(t.Context(), testEnvelope(t, FormatSARIF, aesPayload))
	if err != nil {
		t.Fatal(err)
	}
	if aes.ReadinessStatus != model.Gray || aes.ClassicalPosture.Status != model.Gray || aes.StandardsPosture.Status != model.Gray {
		t.Fatalf("partial safe import must fail closed to GRAY: %+v", aes)
	}
}

func TestNativeImportedStatusCannotOverridePolicyOrPersistRawEvidence(t *testing.T) {
	gateway, _ := NewDefault()
	canary := "PQC-SECRET-CANARY-DO-NOT-PERSIST"
	report := model.Report{
		SchemaVersion: "1.4.0", ToolVersion: "0.24.0", GeneratedAt: testTime(), Target: "repo/acme", Status: model.Green,
		Asset:   model.Asset{ID: "asset-001", Name: "Acme", Type: "repository", LastScanned: testTime()},
		Summary: map[model.Status]int{model.Green: 1}, Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
		Findings: []model.Finding{{ID: "source-id", RuleID: "rsa", Algorithm: "RSA", Status: model.Green,
			Evidence: "-----BEGIN PRIVATE KEY-----" + canary, SemanticFacts: []string{"PUBLIC-KEY=RSA-1024", "KEY_SIZE=" + canary, canary}, Location: model.Location{File: "src/main.go", Line: 3}}},
		CBOM: []model.Component{{Name: canary, Type: "cryptographic-asset", Path: "src/" + canary, Algorithms: []string{"RSA", canary}, Version: canary}},
	}
	payload, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := gateway.Normalize(t.Context(), testEnvelope(t, FormatPQCScanReport, payload))
	if err != nil {
		t.Fatal(err)
	}
	if batch.SourceClaimedStatus != "GREEN" || batch.ReadinessStatus != model.Red || batch.Findings[0].Status != model.Red {
		t.Fatalf("source policy claim affected normalized posture: %+v", batch)
	}
	encoded, _ := json.Marshal(batch)
	if strings.Contains(string(encoded), canary) || strings.Contains(string(encoded), "PRIVATE KEY") {
		t.Fatal("raw evidence or private key marker reached persisted normalized output")
	}
}

func TestCycloneDXCBOMProvenanceAndMixedPosture(t *testing.T) {
	gateway, _ := NewDefault()
	payload := []byte(`{
  "bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000001","version":1,
  "components":[
    {"type":"cryptographic-asset","bom-ref":"crypto/rsa","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"pke","algorithmFamily":"RSA","parameterSetIdentifier":"2048","cryptoFunctions":["encrypt"]}}},
    {"type":"cryptographic-asset","bom-ref":"crypto/mlkem","name":"ML-KEM-768","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem","algorithmFamily":"ML-KEM","parameterSetIdentifier":"768","cryptoFunctions":["keyderive"]}}},
    {"type":"library","bom-ref":"openssl","name":"OpenSSL"}
  ]
}`)
	batch, err := gateway.Normalize(t.Context(), testEnvelope(t, FormatCycloneDX, payload))
	if err != nil {
		t.Fatal(err)
	}
	if batch.ReadinessStatus != model.Yellow || len(batch.Findings) != 2 || len(batch.CBOM) != 2 {
		t.Fatalf("unexpected mixed CBOM posture: %+v", batch)
	}
	if batch.CBOM[0].Ecosystem != "CycloneDX" || batch.CBOM[0].Path != "crypto/rsa" {
		t.Fatalf("CBOM provenance lost: %+v", batch.CBOM[0])
	}
}

func TestEnvelopeValidationAndAdapterBoundaries(t *testing.T) {
	payload := []byte(`{"version":"2.1.0","runs":[{"results":[]}]}`)
	envelope := testEnvelope(t, FormatSARIF, payload)
	envelope.PayloadDigest = "sha3-384:" + strings.Repeat("0", 96)
	if err := ValidateEnvelope(envelope); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("digest mismatch accepted: %v", err)
	}

	valid := testEnvelope(t, FormatSARIF, payload)
	encoded, _ := json.Marshal(valid)
	encoded = append(encoded[:len(encoded)-1], []byte(`,"organization_id":"spoofed"}`)...)
	if _, err := Parse(encoded); err == nil || (!strings.Contains(err.Error(), "additional properties") && !strings.Contains(err.Error(), "unknown field")) {
		t.Fatalf("tenant spoofing field accepted: %v", err)
	}

	unknownPayload := []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"vendor/claims-green"}]}]}`)
	gateway, _ := NewDefault()
	batch, err := gateway.Normalize(context.Background(), testEnvelope(t, FormatSARIF, unknownPayload))
	if err != nil {
		t.Fatal(err)
	}
	if batch.ReadinessStatus != model.Gray || len(batch.Findings) != 0 || !hasNotice(batch.Notices, "UNMAPPED_OBSERVATIONS") {
		t.Fatalf("unknown vendor rule was not isolated: %+v", batch)
	}
}

func FuzzParseEvidenceEnvelope(f *testing.F) {
	payload := []byte(`{"version":"2.1.0","runs":[{"results":[]}]}`)
	envelope := testEnvelope(f, FormatSARIF, payload)
	seed, _ := json.Marshal(envelope)
	f.Add(seed)
	f.Add([]byte(`{"organization_id":"spoofed"}`))
	f.Add([]byte(`{"schema_version":"1.0.0","payload":{"private_key":"-----BEGIN PRIVATE KEY-----"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := Parse(data)
		if err != nil {
			return
		}
		gateway, err := NewDefault()
		if err != nil {
			t.Fatal(err)
		}
		batch, err := gateway.Normalize(t.Context(), parsed)
		if err != nil {
			return
		}
		if err := ValidateBatch(batch); err != nil {
			t.Fatalf("successful normalization produced invalid batch: %v", err)
		}
	})
}

func testEnvelope(t testing.TB, format Format, payload []byte) Envelope {
	t.Helper()
	digest, err := contentdigest.Compute(payload, contentdigest.DefaultAlgorithm)
	if err != nil {
		t.Fatal(err)
	}
	return Envelope{SchemaVersion: SchemaVersion, ImportID: "import-001", AssetID: "asset-001", Format: format,
		Source: Source{Name: "Example Scanner", Version: "1.2.3", IntegrationID: "integration-001"},
		Target: Target{Kind: "repository", Identifier: "repo/acme", Revision: "abc123"}, CollectedAt: testTime(),
		PayloadDigest: digest, Payload: append(json.RawMessage(nil), payload...)}
}

func testTime() time.Time { return time.Date(2026, time.August, 14, 12, 0, 0, 0, time.UTC) }

func hasNotice(notices []Notice, code string) bool {
	for _, notice := range notices {
		if notice.Code == code {
			return true
		}
	}
	return false
}
