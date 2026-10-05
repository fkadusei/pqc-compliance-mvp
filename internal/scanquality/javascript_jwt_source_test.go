package scanquality

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

// Expectations describe the authored source's requests, independent of scanner output.
func TestJavaScriptJWTSourceOracle(t *testing.T) {
	root := "../../testdata/repositories/javascript-jwt"
	source, err := os.ReadFile(filepath.Join(root, "Requests.js"))
	if err != nil {
		t.Fatal(err)
	}
	type expected struct {
		line                        int
		label, use, digest, padding string
		operation                   model.CryptoOperation
		confidence                  string
		quantum                     bool
		classical                   model.Status
	}
	want := []expected{
		{6, "RSA (JWS RS256 source request)", "signing-source-observation", "SHA-256", "PKCS1v1.5", model.OperationSigning, "MEDIUM", true, model.Gray},
		{7, "Unresolved JWT/JWS signature source call", "verification-source-observation", "", "", model.OperationVerification, "MEDIUM", false, model.Gray},
		{8, "HMAC (JWS HS256 source request)", "signing-source-observation", "SHA-256", "", model.OperationMessageAuthentication, "MEDIUM", false, model.Gray},
		{9, "RSA (JWS PS384 source request)", "verification-source-observation", "SHA-384", "PSS", model.OperationVerification, "MEDIUM", true, model.Gray},
		{10, "ECDSA (JWS ES256 source request)", "signing-factory-observation", "SHA-256", "", model.OperationUnknown, "LOW", true, model.Gray},
		{11, "RSA (JWS RS512 source request)", "verification-factory-observation", "SHA-512", "PKCS1v1.5", model.OperationUnknown, "LOW", true, model.Gray},
		{12, "HMAC (JWS HS384 source request)", "signing-source-observation", "SHA-384", "", model.OperationMessageAuthentication, "MEDIUM", false, model.Gray},
		{13, "Unresolved JWT/JWS signature source call", "signing-source-observation", "", "", model.OperationSigning, "MEDIUM", false, model.Gray},
		{14, "Unsigned JWS (none source request)", "signing-source-observation", "", "", model.OperationSigning, "MEDIUM", false, model.Red},
		{15, "Unresolved JWT/JWS signature source call", "signing-source-observation", "", "", model.OperationSigning, "MEDIUM", false, model.Gray},
		{16, "Unresolved JWT/JWS signature source call", "signing-source-observation", "", "", model.OperationSigning, "MEDIUM", false, model.Gray},
		{17, "Unresolved JWT/JWS signature source call", "signing-source-observation", "", "", model.OperationSigning, "MEDIUM", false, model.Gray},
		{18, "RSA (JWS RS256 source request)", "verification-source-observation", "SHA-256", "PKCS1v1.5", model.OperationVerification, "MEDIUM", true, model.Gray},
		{18, "ECDSA (JWS ES256 source request)", "verification-source-observation", "SHA-256", "", model.OperationVerification, "MEDIUM", true, model.Gray},
		{19, "Unresolved JWT/JWS signature source call", "unresolved-operation-observation", "", "", model.OperationUnknown, "LOW", false, model.Gray},
		{20, "Unresolved JWT/JWS signature source call", "signing-source-observation", "", "", model.OperationSigning, "MEDIUM", false, model.Gray},
		{21, "Unresolved JWT/JWS signature source call", "verification-factory-observation", "", "", model.OperationUnknown, "LOW", false, model.Gray},
		{22, "Unsigned JWS (none source request)", "signing-source-observation", "", "", model.OperationSigning, "MEDIUM", false, model.Red},
	}
	for _, w := range want {
		if w.line > len(strings.Split(string(source), "\n")) {
			t.Fatal("oracle source line absent")
		}
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "jwt-source", Name: "JWT source requests", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != len(want) {
		t.Fatalf("JWT source inventory=%d want=%d", len(r.Findings), len(want))
	}
	seen := map[string]bool{}
	for i, f := range r.Findings {
		w := want[i]
		params := model.CryptographicParameters{Digest: w.digest, Padding: w.padding, Operation: w.operation, OperationConfidence: w.confidence}
		if f.RuleID != "javascript-jwt-signature" || f.Location.Line != w.line || f.Algorithm != w.label || f.Use != w.use || f.QuantumRisk != w.quantum || f.Classical == nil || f.Classical.Status != w.classical || f.Parameters == nil || *f.Parameters != params || seen[f.ID] || f.Status == model.Green {
			t.Fatalf("oracle mismatch at source line %d: %+v", w.line, f)
		}
		seen[f.ID] = true
		pruned := f
		pruned.Evidence = ""
		pruned.SemanticFacts = nil
		got := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if *got.Parameters != params || got.Classical.Status != w.classical {
			t.Fatal("metadata pruning changed request interpretation")
		}
	}
	b, err := json.Marshal(r)
	if err != nil || report.ValidateJSON(b) != nil || r.Assessment == nil || r.Assessment.Status != model.Red {
		t.Fatal("JSON/assessment contract")
	}
	if err := report.HTML(filepath.Join(t.TempDir(), "report.html"), r); err != nil {
		t.Fatal(err)
	}
}

func TestJavaScriptJWTCampaignSourceAnchors(t *testing.T) {
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: filepath.Join(campaignRoot, "jsonwebtoken", "repo"), Asset: model.Asset{ID: "jwt-campaign", Name: "JWT campaign", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[int]string{"sign.js": {232: "signing-factory-observation", 246: "signing-source-observation"}, "verify.js": {165: "verification-source-observation"}}
	for _, f := range r.Findings {
		name := filepath.Base(f.Location.File)
		use := want[name][f.Location.Line]
		if use == "" || f.RuleID != "javascript-jwt-signature" || f.Use != use || f.Algorithm != "Unresolved JWT/JWS signature source call" || f.QuantumRisk || f.Parameters == nil || f.Parameters.Digest != "" || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Classical.Status != model.Gray {
			t.Fatalf("unreviewed/guessed JWT campaign finding: %s:%d %s", name, f.Location.Line, f.RuleID)
		}
		delete(want[name], f.Location.Line)
	}
	for name, locations := range want {
		if len(locations) != 0 {
			t.Fatalf("missing source anchors %s %v", name, locations)
		}
	}
	if len(r.Findings) != 3 || r.Coverage.FilesFailed != 0 || len(r.Errors) != 0 || r.Status == model.Green {
		t.Fatal("JWT campaign source checkpoint/coverage")
	}
}

func TestJavaScriptJWTKeyPayloadTokenArgumentsNeverReported(t *testing.T) {
	root := t.TempDir()
	canary := "PQC_JWT_DERIVED_SECRET_CANARY_7e84"
	source := `const jwt=require('jsonwebtoken');const jws=require('jws');
 jwt.sign('PAYLOAD_` + canary + `','KEY_` + canary + `',{algorithm:'RS256'});
 jws.verify('TOKEN_` + canary + `','HS256','KEY_` + canary + `');
 consume(jws.sign({header:{alg:'none'},payload:'PAYLOAD_` + canary + `',secret:derive('KEY_` + canary + `')}));`
	if err := os.WriteFile(filepath.Join(root, "S.js"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "jwt-safety", Name: "JWT synthetic safety", Type: "repository"}})
	if err != nil || len(r.Findings) != 3 {
		t.Fatalf("opaque JWT calls err=%v findings=%d", err, len(r.Findings))
	}
	out := t.TempDir()
	jp, hp := filepath.Join(out, "report.json"), filepath.Join(out, "report.html")
	if report.JSON(jp, r) != nil || report.HTML(hp, r) != nil {
		t.Fatal("report emission")
	}
	for _, path := range []string{jp, hp} {
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), canary) || strings.Contains(string(b), "derive(") {
			t.Fatal("key/token/payload or nested key expression entered report")
		}
	}
}
