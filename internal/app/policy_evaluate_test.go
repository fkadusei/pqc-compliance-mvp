package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyeval"
)

func TestPolicyEvaluateRealScanAndTwoProfiles(t *testing.T) {
	e, err := engine.NewDefault(Version)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(context.Background(), engine.RepositoryRequest{Target: "../../testdata/repositories/npm-lockfile-evidence", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rp := filepath.Join(dir, "report.json")
	body, _ := json.Marshal(r)
	if err := os.WriteFile(rp, body, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file string
		want policyeval.Outcome
	}{{"rsa-minimum-2048.json", policyeval.Pass}, {"rsa-minimum-3072.json", policyeval.Fail}} {
		b, err := os.ReadFile("../../testdata/policies/" + tc.file)
		if err != nil {
			t.Fatal(err)
		}
		p, err := policyeval.ParseProfile(b)
		if err != nil {
			t.Fatal(err)
		}
		p.EffectiveAt = r.GeneratedAt.Add(-time.Hour)
		expires := r.GeneratedAt.Add(time.Hour)
		p.ExpiresAt = &expires
		b, _ = json.Marshal(p)
		pp := filepath.Join(dir, tc.file)
		os.WriteFile(pp, b, 0600)
		var out, errs bytes.Buffer
		if err := Run(context.Background(), []string{"policy-evaluate", "--report", rp, "--profile", pp, "--at", r.GeneratedAt.Format(time.RFC3339Nano)}, &out, &errs); err != nil {
			t.Fatal(err)
		}
		var result policyeval.Result
		if json.Unmarshal(out.Bytes(), &result) != nil || result.Outcome != tc.want {
			t.Fatal(out.String())
		}
		if result.Mode != "LOCAL_PREVIEW" || result.EvidenceTrust != "LOCAL_REPORT_NOT_SIGNATURE_VERIFIED" {
			t.Fatal("preview misrepresented")
		}
	}
	after, _ := os.ReadFile(rp)
	if !bytes.Equal(body, after) {
		t.Fatal("report was rewritten")
	}
	if r.Status != model.Red {
		t.Fatal("key-size pass changed quantum posture")
	}
}

func TestPolicyInputRejectsSymlinkAndOversize(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "input")
	os.WriteFile(p, []byte("12345"), 0600)
	if _, err := readPolicyInput(p, 4); err == nil {
		t.Fatal("oversize accepted")
	}
	if _, err := readPolicyInput(dir, 20); err == nil {
		t.Fatal("directory accepted")
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(p, link) == nil {
		if _, err := readPolicyInput(link, 20); err == nil {
			t.Fatal("symlink accepted")
		}
	}
}
