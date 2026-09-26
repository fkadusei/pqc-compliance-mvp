package policyeval

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/report"
)

func TestSnapshotBindsPolicyAndDecisions(t *testing.T) {
	body, d := scanFixture(t)
	s, err := Select(body, d, "test", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	req := engine.RepositoryRequest{Target: "../../testdata/repositories/npm-lockfile-evidence", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}}
	r, p, err := s.ScanRepository(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if p.EvaluatedPolicy == nil || policyprofile.VerifyDigest(*p.EvaluatedPolicy, p.ProfileDigest) != nil {
		t.Fatal("snapshot not bound")
	}
	for _, mutate := range []func(*Result){
		func(p *Result) { p.EvaluatedPolicy = nil },
		func(p *Result) { p.EvaluatedPolicy.Name = "changed" },
		func(p *Result) {
			p.EvaluatedPolicy.Rules[0].Requirement.Minimum = 3072
			p.ProfileDigest, _ = policyprofile.Digest(*p.EvaluatedPolicy)
		},
		func(p *Result) { p.ProfileVersion = "other" },
		func(p *Result) { p.SchemaVersion = "1.1.0" },
		func(p *Result) { p.Decisions[0].Reference = "changed" },
	} {
		b, _ := json.Marshal(p)
		var bad Result
		json.Unmarshal(b, &bad)
		mutate(&bad)
		if _, err := MarshalResult(bad); err == nil {
			t.Fatal("snapshot substitution accepted")
		}
		if err := report.HTMLWithPolicy(filepath.Join(t.TempDir(), "bad.html"), r, bad); err == nil {
			t.Fatal("bad snapshot rendered")
		}
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := report.HTMLWithPolicy(path, r, p); err != nil {
		t.Fatal(err)
	}
	h, _ := os.ReadFile(path)
	for _, v := range []string{"View evaluated policy", "Declared issuer", "Effective from", "Expiry", "urn:example:policy", "Exact evaluated policy JSON"} {
		if !strings.Contains(string(h), v) {
			t.Fatal("snapshot field absent", v)
		}
	}
	// Changing a returned snapshot cannot mutate the compiled selection.
	p.EvaluatedPolicy.Rules[0].Requirement.Minimum = 1
	rAgain, again, err := s.ScanRepository(context.Background(), req)
	if err != nil || again.EvaluatedPolicy.Rules[0].Requirement.Minimum != 2048 {
		t.Fatal("selection aliased result")
	}
	// Historical records stay historical; no policy file is looked up to fill gaps.
	again.SchemaVersion = "1.1.0"
	again.EvaluatedPolicy = nil
	if err := report.HTMLWithPolicy(path, rAgain, again); err != nil {
		t.Fatal(err)
	}
	h, _ = os.ReadFile(path)
	if !strings.Contains(string(h), "Policy snapshot unavailable") {
		t.Fatal("legacy snapshot was invented")
	}
}
