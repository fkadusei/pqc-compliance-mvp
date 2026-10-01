package scanquality

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
)

const (
	googleUUIDRepoRoot       = "../../testdata/public_repositories/google-uuid-v1.6.0/repo"
	googleUUIDSnapshotSHA256 = "4d7bdcf54d1fa4a8220c2397af9809af6ec3ee5c81076c278c553078382a1301"
)

// This is a fixed, licensed public source snapshot. Test code never imports,
// compiles, executes or fetches the target; the product scan remains read-only.
func TestPinnedWholeGoogleUUIDRepository(t *testing.T) {
	paths, snapshot := inspectPublicSnapshot(t, googleUUIDRepoRoot)
	if len(paths) != 31 || snapshot != googleUUIDSnapshotSHA256 {
		t.Fatalf("public fixture identity changed: files=%d canonical_sha256=%s", len(paths), snapshot)
	}
	license, err := os.ReadFile(filepath.Join(googleUUIDRepoRoot, "LICENSE"))
	if err != nil || !bytes.Contains(license, []byte("Copyright (c) 2009,2014 Google Inc.")) || !bytes.Contains(license, []byte("Redistribution and use in source and binary forms")) {
		t.Fatal("pinned BSD-style license is missing or changed")
	}
	hashSource, err := os.ReadFile(filepath.Join(googleUUIDRepoRoot, "hash.go"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(hashSource), "\n")
	if len(lines) < 58 || !strings.Contains(lines[49], "md5.New()") || !strings.Contains(lines[57], "sha1.New()") {
		t.Fatal("authored direct-call oracle no longer matches source intent")
	}
	e, err := engine.NewDefault("quality-test")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: googleUUIDRepoRoot, Asset: model.Asset{ID: "google-uuid-v1.6.0", Name: "google-uuid-v1.6.0", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	want := Case{Filename: "hash.go", Expected: []Expected{{RuleID: "md5", Line: 50}, {RuleID: "sha1", Line: 58}}}
	got := score(want, r.Findings)
	if got.Counts.TruePositives != 2 || got.Counts.FalsePositives != 0 || got.Counts.FalseNegatives != 0 || got.Counts.Observed != 2 {
		t.Fatalf("whole-repository direct-call checkpoint changed: %+v", got.Counts)
	}
	if r.Coverage.FilesDiscovered != 31 || r.Coverage.FilesScanned != 24 || r.Coverage.FilesSkipped != 5 || r.Coverage.FilesIgnored != 4 || r.Coverage.FilesUnsupported != 2 || r.Coverage.ManifestsDiscovered != 1 || r.Coverage.ManifestsAnalyzed != 1 || r.Coverage.Complete() || len(r.Errors) != 0 || r.Status != model.Gray {
		t.Fatalf("whole-repository coverage checkpoint changed: discovered=%d scanned=%d skipped=%d ignored=%d unsupported=%d manifests=%d/%d errors=%d status=%s", r.Coverage.FilesDiscovered, r.Coverage.FilesScanned, r.Coverage.FilesSkipped, r.Coverage.FilesIgnored, r.Coverage.FilesUnsupported, r.Coverage.ManifestsDiscovered, r.Coverage.ManifestsAnalyzed, len(r.Errors), r.Status)
	}
	for _, finding := range r.Findings {
		if finding.Detector != "go-ast-v3" || finding.Location.File != "hash.go" || strings.Contains(finding.Evidence, "PRIVATE KEY") {
			t.Fatal("unexpected evidence source or private-material marker in public scan")
		}
	}
}

func inspectPublicSnapshot(t *testing.T, root string) ([]string, string) {
	t.Helper()
	var paths []string
	total := int64(0)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || !fs.ValidPath(filepath.ToSlash(rel)) || entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("unsafe public fixture path")
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 64*1024 {
			return fmt.Errorf("unsafe public fixture file")
		}
		total += info.Size()
		if total > 256*1024 || len(paths) >= 64 {
			return fmt.Errorf("public fixture exceeds bounded inventory")
		}
		paths = append(paths, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	digest := sha256.New() // Test-only fixture identity, not product posture authority.
	for _, rel := range paths {
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || bytes.Contains(bytes.ToUpper(body), []byte("PRIVATE KEY")) {
			t.Fatal("public fixture is unavailable or contains private-material text")
		}
		digest.Write([]byte(rel))
		digest.Write([]byte{0})
		digest.Write(body)
		digest.Write([]byte{0})
	}
	return paths, fmt.Sprintf("%x", digest.Sum(nil))
}
