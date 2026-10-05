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

func TestGoRSASignaturePolicyAndPrunedMetadata(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: "../../testdata/repositories/go-rsa-signatures", Asset: model.Asset{ID: "rsa-signatures", Name: "RSA source signatures", Type: "repository"}})
	if err != nil || len(r.Findings) != 11 {
		t.Fatalf("eleven source sites differ: err=%v count=%d", err, len(r.Findings))
	}
	counts := map[model.Status]int{}
	for _, f := range r.Findings {
		counts[f.Classical.Status]++
		if f.RuleID != "go-rsa-signature" || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Classical.Status == model.Green {
			t.Fatal("signature algorithm became key/runtime approval")
		}
		pruned := f
		pruned.SemanticFacts = nil
		pruned.Evidence = ""
		after := (classical.NISTBaseline{}).Evaluate([]model.Finding{pruned}, r.Coverage, 0).Findings[0]
		if *after.Parameters != *f.Parameters || after.Classical.Status != f.Classical.Status {
			t.Fatal("signature metadata lost role/selector/verdict")
		}
	}
	if counts[model.Red] != 4 || counts[model.Yellow] != 2 || counts[model.Gray] != 5 {
		t.Fatalf("classical counts differ %v", counts)
	}
	encoded, err := json.Marshal(r)
	if err != nil || report.ValidateJSON(encoded) != nil {
		t.Fatal("signature report schema")
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if report.HTML(path, r) != nil {
		t.Fatal("report render")
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "PSS") || !strings.Contains(string(body), "PKCS1v1.5") {
		t.Fatal("signature parameters missing from report")
	}
}

func TestGoRSASignaturesSameLineAndArgumentIsolation(t *testing.T) {
	root := t.TempDir()
	body := `package p; import "crypto/rsa"; import "crypto";func F(){rsa.SignPKCS1v15(reader,Key("KEY_CANARY"),crypto.SHA1,Message("DATA_CANARY"));rsa.VerifyPSS(Pub("PUBLIC_CANARY"),crypto.SHA256,d,Signature("SIG_CANARY"),nil)}`
	if os.WriteFile(filepath.Join(root, "F.go"), []byte(body), 0600) != nil {
		t.Fatal("staging")
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "privacy", Name: "Privacy", Type: "repository"}})
	if err != nil || len(r.Findings) != 2 || r.Findings[0].ID == r.Findings[1].ID {
		t.Fatal("same-line identity/argument isolation failed")
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence+strings.Join(f.SemanticFacts, " "), "CANARY") || f.Parameters.KeySizeBits != 0 {
			t.Fatal("private/key properties leaked")
		}
	}
	encoded, _ := json.Marshal(r)
	if strings.Contains(string(encoded), "CANARY") {
		t.Fatal("private arguments reached report")
	}
}

func TestGoRSASignaturePinnedJWTSourceSites(t *testing.T) {
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: filepath.Join(campaignRoot, "jwt-go", "repo"), Asset: model.Asset{ID: "jwt", Name: "JWT source selection", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, f := range r.Findings {
		if f.RuleID != "go-rsa-signature" {
			continue
		}
		seen[f.Location.File]++
		if f.Parameters.KeySizeBits != 0 || f.Parameters.Digest != "" || f.Classical.Status != model.Gray {
			t.Fatal("JWT receiver/hash/key fields inferred without proof")
		}
	}
	if len(r.Findings) != 6 || seen["rsa.go"] != 2 || seen["rsa_pss.go"] != 2 {
		t.Fatalf("four RSA sites missing: %v", seen)
	}
}

func TestGoRSASignatureBudgetReportsPartialCoverage(t *testing.T) {
	root := t.TempDir()
	body := `package p; import "crypto/rsa";func F(){` + strings.Repeat(`rsa.SignPKCS1v15(r,k,h,d);`, 1025) + `}`
	if os.WriteFile(filepath.Join(root, "F.go"), []byte(body), 0600) != nil {
		t.Fatal("staging")
	}
	e, _ := engine.NewDefault("0.100.0")
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "bound", Name: "Bound", Type: "repository"}})
	if err != nil || r.Coverage.FilesFailed != 1 || r.Coverage.Complete() || len(r.Findings) != 1024 || len(r.Errors) != 1 || r.Status == model.Green {
		t.Fatalf("signature overflow gained complete coverage: %v %d", err, len(r.Findings))
	}
}
