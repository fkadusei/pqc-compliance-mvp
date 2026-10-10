package scanquality

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

const (
	securecookieRoot           = "../../testdata/public_repositories/gorilla-securecookie-v1.1.2/repo"
	securecookieSnapshotSHA256 = "d8f7c1779647f323a306681c7e7d60d3d7c253e53cf8db8c7e889386ddef2315"
)

// An independently reviewed public source specimen, never imported, built,
// executed or refreshed by the test runner. The reviewer record stays local.
func TestPinnedSecurecookieGoSourceObservations(t *testing.T) {
	paths, digest := inspectPublicSnapshot(t, securecookieRoot)
	if len(paths) != 14 || digest != securecookieSnapshotSHA256 {
		t.Fatalf("securecookie public snapshot changed: files=%d digest=%s", len(paths), digest)
	}
	license, err := os.ReadFile(filepath.Join(securecookieRoot, "LICENSE"))
	if err != nil || !bytes.Contains(license, []byte("Copyright (c) 2023 The Gorilla Authors")) || !bytes.Contains(license, []byte("Redistribution and use in source and binary forms")) {
		t.Fatal("pinned upstream BSD-style license missing")
	}
	code, err := os.ReadFile(filepath.Join(securecookieRoot, "securecookie.go"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(code), "\n")
	if len(lines) < 517 || !strings.Contains(lines[383], "subtle.ConstantTimeCompare") || !strings.Contains(lines[516], "io.ReadFull(rand.Reader, k)") {
		t.Fatal("independently reviewed Go source anchors changed")
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: securecookieRoot,
		Asset: model.Asset{ID: "gorilla-securecookie-v1.1.2", Name: "gorilla/securecookie v1.1.2 public specimen", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	type site struct {
		Rule, File, Detector string
		Line                 int
	}
	got := make([]site, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Status != model.Gray || f.QuantumRisk || strings.Contains(f.Evidence, "PRIVATE KEY") || f.RuleVersion != "1.24.0" {
			t.Fatal("public source observation gained unsupported posture or unsafe evidence")
		}
		if f.RuleID == "go-ctr-stream-source" && (f.Use != "ctr-stream-transform-source" || f.Algorithm != "CTR (block algorithm unresolved)" ||
			f.Parameters == nil || f.Parameters.Operation != model.OperationUnknown || f.Parameters.CipherMode != "" || f.Parameters.KeySizeBits != 0) {
			t.Fatal("reviewed CTR source region invented block, direction or IV certainty")
		}
		got = append(got, site{f.RuleID, f.Location.File, f.Detector, f.Location.Line})
	}
	want := []site{
		{"hmac", "securecookie.go", "go-ast-v4", 282},
		{"hmac", "securecookie.go", "go-ast-v4", 325},
		{"go-constant-time-compare", "securecookie.go", "go-ast-v5", 384},
		{"go-ctr-stream-source", "securecookie.go", "go-ast-v6", 402},
		{"go-ctr-stream-source", "securecookie.go", "go-ast-v6", 420},
		{"go-crypto-rng-read", "securecookie.go", "go-ast-v5", 517},
		{"hmac", "securecookie_test.go", "go-ast-v4", 122},
		{"aes-block", "securecookie_test.go", "go-ast-v4", 135},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("securecookie observed sites changed: got=%+v want=%+v", got, want)
	}
	if r.Coverage.FilesDiscovered != 14 || r.Coverage.FilesScanned != 8 || r.Coverage.FilesSkipped != 5 ||
		r.Coverage.FilesIgnored != 4 || r.Coverage.FilesUnsupported != 1 || r.Coverage.FilesFailed != 0 ||
		r.Coverage.ManifestsDiscovered != 1 || r.Coverage.ManifestsAnalyzed != 1 || r.Coverage.Complete() || len(r.Errors) != 0 || r.Status != model.Gray {
		t.Fatalf("securecookie coverage or posture changed: %+v errors=%d status=%s", r.Coverage, len(r.Errors), r.Status)
	}
}
