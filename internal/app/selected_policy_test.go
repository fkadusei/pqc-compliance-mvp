package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
)

func selectedProfile(t *testing.T) (string, string) {
	t.Helper()
	body, err := os.ReadFile("../../testdata/policies/rsa-minimum-3072.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := policyeval.ParseProfile(body)
	if err != nil {
		t.Fatal(err)
	}
	p.EffectiveAt = time.Now().UTC().Add(-time.Hour)
	v := time.Now().UTC().Add(time.Hour)
	p.ExpiresAt = &v
	p.Compatibility.JobSchemaVersions = []string{policyeval.LocalScanContext}
	rd, _ := cryptodb.EmbeddedDigest()
	p.Compatibility.RulesetDigests = []string{rd}
	body, _ = json.Marshal(p)
	path := filepath.Join(t.TempDir(), "profile.json")
	os.WriteFile(path, body, 0600)
	d, _ := policyprofile.Digest(p)
	return path, d
}

func TestNormalScanExecutesPinnedProfile(t *testing.T) {
	path, digest := selectedProfile(t)
	dir := filepath.Join(t.TempDir(), "result")
	args := []string{"scan", "--policy-profile", path, "--policy-digest", digest, "--coverage-paths", "--source-roles", "--output", dir, "../../testdata/repositories/npm-lockfile-evidence"}
	var out, errs bytes.Buffer
	if err := Run(context.Background(), args, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Selected local policy:") || !strings.Contains(out.String(), "FAIL") {
		t.Fatal(out.String())
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	var r model.Report
	if json.Unmarshal(raw, &r) != nil {
		t.Fatal("missing report")
	}
	localPaths, err := os.ReadFile(filepath.Join(dir, "coverage-paths.json"))
	if err != nil {
		t.Fatal("selected-policy local path companion missing")
	}
	var detail model.LocalCoveragePaths
	if json.Unmarshal(localPaths, &detail) != nil || detail.Scope != model.LocalCoveragePathsScope ||
		detail.TotalSkipped != r.Coverage.FilesSkipped || detail.TotalIgnored != r.Coverage.FilesIgnored ||
		r.LocalCoveragePaths != nil || bytes.Contains(raw, []byte("coverage-paths")) {
		t.Fatal("local coverage paths changed selected-policy report authority")
	}
	localRoles, err := os.ReadFile(filepath.Join(dir, "source-roles.json"))
	if err != nil {
		t.Fatal("selected-policy local source-role companion missing")
	}
	var roles model.LocalSourceRoles
	if json.Unmarshal(localRoles, &roles) != nil || roles.FindingCount != len(r.Findings) ||
		roles.GoTestSourceCount+roles.UnresolvedCount != len(r.Findings) || r.LocalSourceRoles != nil ||
		bytes.Contains(raw, []byte("GO_TEST_SOURCE")) {
		t.Fatal("local source roles changed selected-policy report authority")
	}
	rawPolicy, _ := os.ReadFile(filepath.Join(dir, "policy-evaluation.json"))
	var result policyeval.Result
	if json.Unmarshal(rawPolicy, &result) != nil {
		t.Fatal("missing policy result")
	}
	canonical, _ := json.Marshal(r)
	ed, _ := contentdigest.Compute(canonical, contentdigest.DefaultAlgorithm)
	if result.EvidenceDigest != ed || result.ProfileDigest != digest || result.Outcome != policyeval.Fail || r.Status != model.Red {
		t.Fatal("policy/report association incorrect")
	}
	html, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	for _, want := range []string{"Selected local policy", "Key size: at least 3072 bits", "The observed value is below the policy minimum.", `href="coverage-paths.json"`, `href="source-roles.json"`} {
		if !strings.Contains(string(html), want) {
			t.Fatal("selected policy omitted from HTML", want)
		}
	}
	if err := Run(context.Background(), args, &out, &errs); err == nil {
		t.Fatal("existing result overwritten")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	if !bytes.Equal(raw, after) {
		t.Fatal("existing report changed")
	}
}

func TestBadPolicyFailsBeforeTargetAndOutput(t *testing.T) {
	path, _ := selectedProfile(t)
	dir := filepath.Join(t.TempDir(), "must-not-exist")
	var out, errs bytes.Buffer
	err := Run(context.Background(), []string{"scan", "--policy-profile", path, "--policy-digest", "sha3-384:" + strings.Repeat("0", 96), "--output", dir, "nonexistent-target"}, &out, &errs)
	if err != policyeval.ErrInvalid {
		t.Fatal("policy did not reject before target", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("output created on invalid policy")
	}
}

func TestPolicyDigestInspection(t *testing.T) {
	path, digest := selectedProfile(t)
	var out, errs bytes.Buffer
	if err := Run(context.Background(), []string{"policy-digest", "--profile", path}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != digest {
		t.Fatal("digest inspection differs from selection")
	}
}
