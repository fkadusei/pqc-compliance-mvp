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

func TestSelectedPolicyHTMLShowsRequirementsWithoutChangingPosture(t *testing.T) {
	for _, minimum := range []int{2048, 3072} {
		body, _ := scanFixture(t)
		p, _ := ParseProfile(body)
		p.Rules[0].Requirement.Minimum = minimum
		p.Rules[0].Reference = `<img src=x onerror="alert(1)">`
		digest, _ := policyprofile.Digest(p)
		body, _ = json.Marshal(p)
		s, err := Select(body, digest, "test", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		r, result, err := s.ScanRepository(context.Background(), engine.RepositoryRequest{Target: "../../testdata/repositories/npm-lockfile-evidence", Asset: model.Asset{ID: "fixture", Name: "Fixture", Type: "repository"}})
		if err != nil {
			t.Fatal(err)
		}
		before, _ := json.Marshal(r)
		path := filepath.Join(t.TempDir(), "report.html")
		if err := report.HTMLWithPolicy(path, r, result); err != nil {
			t.Fatal(err)
		}
		html, _ := os.ReadFile(path)
		for _, want := range []string{"Selected local policy", "Key size: at least", "2048", "Central approval", "not PQC GREEN", "&lt;img"} {
			if !strings.Contains(string(html), want) {
				t.Fatal(want)
			}
		}
		if strings.Contains(string(html), `<img src=x`) {
			t.Fatal("policy reference became HTML")
		}
		after, _ := json.Marshal(r)
		if string(before) != string(after) || r.Assessment.Status != model.Red {
			t.Fatal("view modified baseline")
		}
		if minimum == 2048 && !strings.Contains(string(html), `badge policy-pass`) {
			t.Fatal("requirement PASS lacks neutral scoped presentation")
		}
		if minimum == 2048 && strings.Contains(string(html), "violation classification: DISALLOWED") {
			t.Fatal("passing policy presented as disallowed")
		}
		for _, mutate := range []func(*Result){
			func(x *Result) { x.EvidenceDigest = "sha3-384:" + strings.Repeat("0", 96) },
			func(x *Result) { x.Decisions[0].FindingID = "absent" },
			func(x *Result) { n := 9999; x.Decisions[0].ObservedNumber = &n },
			func(x *Result) { x.Decisions[0].PreviouslySuppressed = true },
			func(x *Result) { x.Summary[Fail]++ },
			func(x *Result) {
				x.Decisions[0].Outcome = Unknown
				x.Outcome = Unknown
				x.Summary = map[Outcome]int{Pass: 0, Fail: 0, Unknown: 1, NotApplicable: 0}
			},
			func(x *Result) { x.Decisions = append(x.Decisions, x.Decisions[0]) },
		} {
			b, _ := json.Marshal(result)
			var bad Result
			json.Unmarshal(b, &bad)
			mutate(&bad)
			if err := report.HTMLWithPolicy(filepath.Join(t.TempDir(), "bad.html"), r, bad); err == nil {
				t.Fatal("inconsistent policy/report pair rendered")
			}
		}
	}
}

func TestEmptyScanPreservesRequirementInHTML(t *testing.T) {
	body, d := scanFixture(t)
	s, err := Select(body, d, "test", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	r, p, err := s.ScanRepository(context.Background(), engine.RepositoryRequest{Target: t.TempDir(), Asset: model.Asset{ID: "empty", Name: "Empty", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Outcome != Unknown || p.Decisions[0].Minimum != 2048 {
		t.Fatal("empty evidence lost requirement")
	}
	path := filepath.Join(t.TempDir(), "report.html")
	if err := report.HTMLWithPolicy(path, r, p); err != nil {
		t.Fatal(err)
	}
	h, _ := os.ReadFile(path)
	if !strings.Contains(string(h), "Key size: at least 2048 bits") || !strings.Contains(string(h), "No observations available") {
		t.Fatal("empty scan misrepresented")
	}
}
