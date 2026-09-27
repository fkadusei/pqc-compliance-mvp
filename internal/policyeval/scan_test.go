package policyeval

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
)

func scanFixture(t *testing.T) ([]byte, string) {
	t.Helper()
	r := fixture()
	r.Profile.EffectiveAt = time.Now().UTC().Add(-time.Hour)
	r.Profile.Compatibility.JobSchemaVersions = []string{LocalScanContext}
	d, err := cryptodb.EmbeddedDigest()
	if err != nil {
		t.Fatal(err)
	}
	r.Profile.Compatibility.RulesetDigests = []string{d}
	body, err := json.Marshal(r.Profile)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := policyprofile.Digest(r.Profile)
	if err != nil {
		t.Fatal(err)
	}
	return body, digest
}

func TestSelectedScanPinsContentAndFreshEvidence(t *testing.T) {
	body, digest := scanFixture(t)
	s, err := Select(body, digest, "test", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for i := range body {
		body[i] = 'x'
	} // Selection owns its parsed copy.
	r, result, err := s.ScanRepository(context.Background(), engine.RepositoryRequest{Target: "../../testdata/repositories/npm-lockfile-evidence", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != model.Red || result.Outcome != Pass || result.Mode != "LOCAL_SCAN" || result.SchemaVersion != "1.2.0" || result.ProfileDigest != digest || result.SelectionAuthority != "EXPLICIT_LOCAL_OPERATOR_DIGEST" {
		t.Fatalf("wrong binding: %+v", result)
	}
	rd, _ := cryptodb.EmbeddedDigest()
	if result.RulesetDigest != rd {
		t.Fatal("ruleset not bound")
	}
	raw, _ := json.Marshal(r)
	ed, _ := contentdigest.Compute(raw, contentdigest.DefaultAlgorithm)
	if ed != result.EvidenceDigest {
		t.Fatal("evidence digest mismatch")
	}
	dir := t.TempDir()
	if err := WriteResult(dir, result); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "policy-evaluation.json")
	saved, _ := os.ReadFile(p)
	if err := WriteResult(dir, result); err == nil {
		t.Fatal("existing result replaced")
	}
	after, _ := os.ReadFile(p)
	if string(saved) != string(after) {
		t.Fatal("existing result changed")
	}
	info, _ := os.Stat(p)
	if info.Mode().Perm() != 0600 {
		t.Fatal("result is not private")
	}
	result.SchemaVersion = "1.0.0"
	if _, err := MarshalResult(result); err == nil {
		t.Fatal("provenance could downgrade to preview schema")
	}
}

func TestSelectionRejectsBeforeScan(t *testing.T) {
	for _, name := range []string{"digest", "engine", "ruleset", "context", "unsupported", "expired"} {
		t.Run(name, func(t *testing.T) {
			body, d := scanFixture(t)
			p, _ := ParseProfile(body)
			version := "test"
			switch name {
			case "digest":
				d = "sha3-384:wrong"
			case "engine":
				version = "other"
			case "ruleset":
				p.Compatibility.RulesetDigests = []string{"sha3-384:" + strings.Repeat("0", 96)}
			case "context":
				p.Compatibility.JobSchemaVersions = []string{LocalJobContext}
			case "unsupported":
				p.Rules[0].Requirement = policyprofile.Requirement{Kind: policyprofile.RequirementCertificateKeyUsage, AllowedValues: []string{"digitalSignature"}}
			case "expired":
				v := time.Now().UTC().Add(-time.Minute)
				p.ExpiresAt = &v
			}
			if name != "digest" {
				d, _ = policyprofile.Digest(p)
			}
			body, _ = json.Marshal(p)
			if s, err := Select(body, d, version, time.Now().UTC()); err == nil || s != nil {
				t.Fatal("invalid selection admitted")
			}
		})
	}
}

func TestConcurrentResultPublicationHasOneWinner(t *testing.T) {
	r, err := Evaluate(context.Background(), fixture())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- WriteResult(dir, r) }()
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("publication winners: %d", wins)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "policy-evaluation.json" {
		t.Fatal("temporary artifact leak")
	}
}

func TestSelectionRechecksExpiryAndCancellation(t *testing.T) {
	body, d := scanFixture(t)
	s, err := Select(body, d, "test", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := s.ScanRepository(ctx, engine.RepositoryRequest{}); err != context.Canceled {
		t.Fatal(err)
	}
	v := time.Now().UTC().Add(-time.Second)
	s.profile.ExpiresAt = &v
	if _, _, err := s.ScanRepository(context.Background(), engine.RepositoryRequest{Target: "must-not-scan"}); err != ErrInvalid {
		t.Fatal("expired selection reached target", err)
	}
}
