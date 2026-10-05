package scanquality

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestOpenSSLSourceOracleAndReport(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "repositories", "openssl-source")
	want := map[string]map[int][]string{
		"requests.c": {
			3: {"object-construction"}, 4: {"key-generation-request"},
			5: {"key-generation-request"}, 6: {"context-construction"},
			7: {"context-construction"}, 8: {"key-configuration-request"},
			9: {"object-construction", "object-construction"},
		},
		"requests.cpp": {2: {"object-construction"}, 3: {"key-generation-request"}},
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "openssl-c9e", Name: "OpenSSL source fixture", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]map[int][]string{}
	ids := map[string]bool{}
	for _, f := range r.Findings {
		if f.RuleID != cryptodb.OpenSSLRSASourceRule || f.Parameters == nil || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Status == model.Green || ids[f.ID] || f.Classical == nil {
			t.Fatalf("unexpected or strength-claiming source finding: %+v", f)
		}
		ids[f.ID] = true
		name := filepath.Base(f.Location.File)
		if seen[name] == nil {
			seen[name] = map[int][]string{}
		}
		seen[name][f.Location.Line] = append(seen[name][f.Location.Line], f.Use)
		generation := f.Use == "key-generation-request"
		if f.QuantumRisk != generation || f.Classical.Status != model.Gray || f.Parameters.OperationConfidence == "HIGH" || generation && f.Parameters.Operation != model.OperationKeyGeneration || !generation && f.Parameters.Operation != model.OperationUnknown {
			t.Fatalf("source role became actual key proof: %+v", f)
		}
		pruned := f
		pruned.SemanticFacts, pruned.Evidence = nil, ""
		got := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if !reflect.DeepEqual(got.Parameters, f.Parameters) || !reflect.DeepEqual(got.Classical, f.Classical) {
			t.Fatalf("metadata-only interpretation drift at %s:%d", name, f.Location.Line)
		}
	}
	if len(r.Findings) != 10 || r.Coverage.FilesFailed != 0 || len(r.Errors) != 0 || r.Status == model.Green || r.Assessment == nil || r.Assessment.Status != model.Red {
		t.Fatalf("fixture findings=%d coverage=%+v errors=%v status=%s", len(r.Findings), r.Coverage, r.Errors, r.Status)
	}
	for name, lines := range want {
		for line, roles := range lines {
			if !reflect.DeepEqual(seen[name][line], roles) {
				t.Fatalf("%s:%d got=%v want=%v", name, line, seen[name][line], roles)
			}
		}
	}
	if len(seen["negative.c"]) != 0 || len(seen["no_include.c"]) != 0 {
		t.Fatal("lookalike source produced OpenSSL evidence")
	}
	b, err := json.Marshal(r)
	if err != nil || report.ValidateJSON(b) != nil || report.HTML(filepath.Join(t.TempDir(), "report.html"), r) != nil {
		t.Fatal("OpenSSL JSON/HTML contract")
	}
}

func TestOpenSSLPocoLegacyAndModernBranchesRemainSourceOnly(t *testing.T) {
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: filepath.Join(campaignRoot, "poco-crypto", "repo"), Asset: model.Asset{ID: "poco-c9e", Name: "POCO selected source", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]string{76: "context-construction", 84: "key-configuration-request", 311: "object-construction", 319: "key-generation-request"}
	for _, f := range r.Findings {
		if f.Location.File != "Crypto/src/RSAKeyImpl.cpp" {
			continue
		}
		role := want[f.Location.Line]
		if role == "" {
			continue
		}
		if f.RuleID != cryptodb.OpenSSLRSASourceRule || f.Use != role || f.QuantumRisk != (role == "key-generation-request") || f.Parameters == nil || f.Parameters.KeySizeBits != 0 {
			t.Fatalf("POCO selected call role mismatch at line %d: %+v", f.Location.Line, f)
		}
		delete(want, f.Location.Line)
	}
	if len(want) != 0 || r.Coverage.FilesFailed != 0 || len(r.Errors) != 0 {
		t.Fatalf("missing source anchors=%v coverage=%+v", want, r.Coverage)
	}
}

func TestOpenSSLArgumentsRemainOpaqueInReports(t *testing.T) {
	root := t.TempDir()
	canary := "OPENSSL_ARGUMENT_CANARY_99be1"
	source := "#include <openssl/rsa.h>\nint f(RSA *r, BIGNUM *e) { return RSA_generate_key_ex(r,1024,derived_" + canary + ",NULL); }\n"
	if err := os.WriteFile(filepath.Join(root, "opaque.c"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "opaque-c9e", Name: "Opaque source", Type: "repository"}})
	if err != nil || len(r.Findings) != 1 {
		t.Fatalf("opaque source err=%v findings=%d", err, len(r.Findings))
	}
	out := t.TempDir()
	for _, name := range []string{"report.json", "report.html"} {
		path := filepath.Join(out, name)
		if name == "report.json" {
			err = report.JSON(path, r)
		} else {
			err = report.HTML(path, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), canary) {
			t.Fatalf("opaque OpenSSL argument entered %s", name)
		}
	}
}

func TestOpenSSLProviderQueryCanaryStaysOutOfReports(t *testing.T) {
	root := t.TempDir()
	canary := "OPENSSL_PROVIDER_QUERY_CANARY_4b3f0"
	source := "#include <openssl/evp.h>\nEVP_CIPHER *f(void) { return EVP_CIPHER_fetch(NULL,\"AES-256-GCM\",\"" + canary + "\"); }\n"
	if err := os.WriteFile(filepath.Join(root, "provider.c"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "provider-query", Name: "Provider query", Type: "repository"}})
	if err != nil || len(r.Findings) != 1 || r.Findings[0].RuleID != "aes-gcm" {
		t.Fatalf("public cipher inventory err=%v findings=%+v", err, r.Findings)
	}
	out := t.TempDir()
	for _, name := range []string{"report.json", "report.html"} {
		path := filepath.Join(out, name)
		if name == "report.json" {
			err = report.JSON(path, r)
		} else {
			err = report.HTML(path, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), canary) {
			t.Fatalf("provider query entered %s", name)
		}
	}
}
