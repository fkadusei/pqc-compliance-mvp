package scanquality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestCSharpHMACInventoryPolicyAndReports(t *testing.T) {
	source := `using System.Security.Cryptography;
class C {
 void M(byte[] data, byte[] key) {
  HMAC mac=Build();
  mac.Key=key;
  mac.ComputeHash(new byte[512]);
  var factory=new HMACSHA256(FACTORY_CANARY);
  var weak=new HMACMD5(WEAK_KEY_CANARY);
 }
 HMACSHA256 field=new HMACSHA256(FIELD_KEY_CANARY);
 byte[] F(byte[] data) { return field.ComputeHash(FIELD_DATA_CANARY); }
}`
	root := t.TempDir()
	if os.WriteFile(filepath.Join(root, "Hmac.cs"), []byte(source), 0600) != nil {
		t.Fatal("fixture write failed")
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "hmac-c8a", Name: "hmac-c8a", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 5 || r.Classical.Status != model.Red || r.Status == model.Green {
		t.Fatalf("inventory/weak-algorithm failure: findings=%d", len(r.Findings))
	}
	counts := map[string]int{}
	for _, f := range r.Findings {
		if f.Parameters == nil || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.AuthenticationTagBits != 0 {
			t.Fatal("key/data numbers became key/tag/strength proof")
		}
		if f.RuleID == "csharp-unresolved-hmac-call" {
			counts["candidate"]++
			if f.Confidence != "LOW" || f.Parameters.Operation != model.OperationUnknown || f.Parameters.OperationConfidence != "LOW" || f.Parameters.Digest != "" || f.Classical.Status != model.Gray {
				t.Fatal("unresolved receiver gained assurance")
			}
		} else if f.Use == "factory-observation" {
			counts["factory"]++
			if f.Parameters.Operation != model.OperationUnknown || f.Parameters.OperationConfidence != "LOW" || !strings.Contains(f.Classical.Reason, "actual message authentication is not established") {
				t.Fatal("construction promoted to operation")
			}
			if f.Parameters.Digest == "MD5" && f.Classical.Status != model.Red {
				t.Fatal("known weak construction erased by unknown operation")
			}
		} else {
			counts["operation"]++
			if f.Parameters.Operation != model.OperationMessageAuthentication || f.Parameters.Digest != "" {
				t.Fatal("generic computation guessed digest")
			}
		}
	}
	if counts["factory"] != 3 || counts["operation"] != 1 || counts["candidate"] != 1 {
		t.Fatalf("roles conflated: %v", counts)
	}
	for _, format := range []string{"json", "html"} {
		path := filepath.Join(t.TempDir(), "report."+format)
		var err error
		if format == "json" {
			err = report.JSON(path, r)
		} else {
			err = report.HTML(path, r)
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "CANARY") {
			t.Fatal("key/data identifier escaped into output")
		}
	}
}

func TestCSharpHMACSameLineAndSpoofClosure(t *testing.T) {
	for _, tc := range []struct {
		file, source string
		count        int
	}{
		{"Same.cs", `using System.Security.Cryptography; class C { void F(byte[] data) { var a=new HMACMD5(key); var b=new HMACSHA256(key); } }`, 1},
		{"Spoof.txt", `HMAC.ComputeHash(<redacted>); parameter-provenance=bounded-csharp-hmac-receiver-v1
HMAC.ComputeHash(<redacted>); receiver-unresolved=csharp-hmac-v1`, 0},
		{"Fake.cs", `class HMAC { void ComputeHash(object x) {} } class C { void F() { HMAC h=new HMAC(); h.ComputeHash(data); } }`, 0},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := t.TempDir()
			if os.WriteFile(filepath.Join(root, tc.file), []byte(tc.source), 0600) != nil {
				t.Fatal("write failed")
			}
			e, _ := engine.NewDefault("0.100.0")
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "hmac-negative", Name: "hmac-negative", Type: "repository"}})
			if err != nil || len(r.Findings) != tc.count {
				t.Fatalf("candidate admission differs: count=%d", len(r.Findings))
			}
			if tc.count > 0 && (r.Findings[0].Classical.Status != model.Red || r.Findings[0].Parameters.Digest != "" || r.Findings[0].Parameters.Operation != model.OperationUnknown) {
				t.Fatal("mixed factory parameters lost weak failure or gained coherence")
			}
		})
	}
}
