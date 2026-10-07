package repository

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

func TestOptInLocalCoveragePathsMatchSkippedFileCounts(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"main.go":   "package sample\n",
		"go.mod":    "module example.test/sample\n",
		"README.md": "public documentation\n",
		"LICENSE":   "public license\n",
		"root.crt":  "not a parsed certificate in the source collector\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	s := Scanner{DB: db}
	with := s.Scan(context.Background(), scanner.Target{Path: root, CaptureCoveragePaths: true})
	without := s.Scan(context.Background(), scanner.Target{Path: root})
	if without.LocalCoveragePaths != nil || !reflect.DeepEqual(with.Coverage, without.Coverage) {
		t.Fatal("opt-in path collection changed the normal scanner result")
	}
	if with.Coverage.FilesDiscovered != 5 || with.Coverage.FilesScanned != 1 || with.Coverage.FilesSkipped != 4 ||
		with.Coverage.FilesIgnored != 2 || with.Coverage.FilesFailed != 0 || len(with.Errors) != 0 {
		t.Fatal("test repository coverage changed")
	}
	want := &model.LocalCoveragePaths{
		SchemaVersion: model.LocalCoveragePathsSchemaVersion, Scope: model.LocalCoveragePathsScope,
		TotalSkipped: 4, TotalIgnored: 2, Entries: []model.LocalCoveragePath{
			{Path: "LICENSE", Kind: model.LocalCoverageIgnored},
			{Path: "README.md", Kind: model.LocalCoverageIgnored},
			{Path: "go.mod", Kind: model.LocalCoverageManifestCandidate},
			{Path: "root.crt", Kind: model.LocalCoverageCertificate},
		},
	}
	if !reflect.DeepEqual(with.LocalCoveragePaths, want) {
		t.Fatalf("local coverage path accounting changed: %+v", with.LocalCoveragePaths)
	}
}

func TestLocalCoveragePathsWithholdUnsafeNamesAndOverflow(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package sample\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 260 {
		name := fmt.Sprintf("doc-%03d.md", i)
		if err := os.WriteFile(filepath.Join(root, name), []byte("documentation\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	unsafe := "secret-token.md"
	if err := os.WriteFile(filepath.Join(root, unsafe), []byte("do not disclose file name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := (Scanner{DB: db}).Scan(context.Background(), scanner.Target{Path: root, CaptureCoveragePaths: true})
	if r.LocalCoveragePaths == nil || r.Coverage.FilesSkipped != 261 || r.Coverage.FilesIgnored != 261 ||
		r.LocalCoveragePaths.TotalSkipped != 261 || r.LocalCoveragePaths.TotalIgnored != 261 ||
		len(r.LocalCoveragePaths.Entries) != model.LocalCoverageMaxEntries || r.LocalCoveragePaths.Withheld != 5 {
		t.Fatal("unsafe/over-budget coverage path accounting changed")
	}
	for _, entry := range r.LocalCoveragePaths.Entries {
		if entry.Path == unsafe || !model.ValidLocalCoveragePath(entry.Path) {
			t.Fatal("unsafe local path was disclosed")
		}
	}
}
