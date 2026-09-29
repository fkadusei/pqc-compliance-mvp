package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNPMReconcileCLI(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "package.json")
	lock := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(manifest, []byte(`{"name":"fixture","dependencies":{"jose":"^6.0.0"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte(`{"lockfileVersion":3,"packages":{"":{"name":"fixture","dependencies":{"jose":"^6.0.0"}},"node_modules/jose":{"version":"6.0.0","resolved":"https://CANARY.invalid/private"},"node_modules/other/node_modules/jose":{"version":"5.9.0"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if err := Run(t.Context(), []string{"npm-reconcile", "--manifest", manifest, "--lock", lock}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Mode   string `json:"mode"`
		Claims []struct {
			State                      string `json:"state"`
			Reason                     string `json:"reason"`
			TopLevelRecordedVersion    string `json:"top_level_recorded_version"`
			AdditionalRecordedVersions int    `json:"additional_recorded_versions"`
		} `json:"claims"`
	}
	if json.Unmarshal(out.Bytes(), &result) != nil || result.Mode != "LOCAL_PAIR_PREVIEW" || len(result.Claims) != 1 || result.Claims[0].State != "UNKNOWN" || result.Claims[0].Reason != "REQUEST_RANGE_NOT_EVALUATED" || result.Claims[0].TopLevelRecordedVersion != "6.0.0" || result.Claims[0].AdditionalRecordedVersions != 1 || strings.Contains(out.String(), "CANARY") || strings.Contains(out.String(), dir) {
		t.Fatalf("wrong bounded preview: %s", out.String())
	}
	other := t.TempDir()
	otherLock := filepath.Join(other, "package-lock.json")
	if err := os.WriteFile(otherLock, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"npm-reconcile", "--manifest", manifest, "--lock", otherLock},
		{"npm-reconcile", "--manifest", lock, "--lock", manifest},
		{"npm-reconcile", "--manifest", manifest, "--lock", filepath.Join(dir, "missing")},
	} {
		out.Reset()
		if err := Run(context.Background(), args, &out, &errOut); err == nil || out.Len() != 0 || strings.Contains(err.Error(), dir) {
			t.Fatalf("invalid pair accepted or leaked: %v %s", err, out.String())
		}
	}
	link := filepath.Join(dir, "linked-package.json")
	if err := os.Symlink(manifest, link); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), []string{"npm-reconcile", "--manifest", link, "--lock", lock}, &out, &errOut); err == nil {
		t.Fatal("symlink input accepted")
	}
}
