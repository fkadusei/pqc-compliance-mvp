package runtimeprep

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrepareCreatesAndRevalidatesOnlyPrivateLeaves(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	outbox := filepath.Join(root, "outbox")
	config := Config{WorkspaceDirectory: workspace, OutboxDirectory: outbox}
	if err := Prepare(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(t.Context(), config); err != nil {
		t.Fatal("idempotent revalidation failed")
	}
	for _, path := range []string{workspace, outbox} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("unsafe runtime path %s", path)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
			t.Fatalf("mode=%#o", info.Mode().Perm())
		}
	}
}

func TestPrepareRejectsUnsafeExistingOrAmbiguousPaths(t *testing.T) {
	root := t.TempDir()
	private := filepath.Join(root, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(root, "public")
	if err := os.Mkdir(public, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	for name, config := range map[string]Config{
		"relative":   {WorkspaceDirectory: "relative", OutboxDirectory: private},
		"same":       {WorkspaceDirectory: private, OutboxDirectory: private},
		"root":       {WorkspaceDirectory: string(filepath.Separator), OutboxDirectory: private},
		"public":     {WorkspaceDirectory: public, OutboxDirectory: private},
		"file":       {WorkspaceDirectory: file, OutboxDirectory: private},
		"symlink":    {WorkspaceDirectory: link, OutboxDirectory: private},
		"whitespace": {WorkspaceDirectory: private + " ", OutboxDirectory: filepath.Join(root, "new")},
	} {
		t.Run(name, func(t *testing.T) {
			if err := Prepare(t.Context(), config); err == nil {
				t.Fatal("unsafe runtime path accepted")
			}
		})
	}
}

func TestPrepareRollsBackFirstNewLeafWhenSecondFails(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace")
	outbox := filepath.Join(root, "outbox")
	if err := os.WriteFile(outbox, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(t.Context(), Config{WorkspaceDirectory: workspace, OutboxDirectory: outbox}); err == nil {
		t.Fatal("occupied outbox accepted")
	}
	if _, err := os.Lstat(workspace); !os.IsNotExist(err) {
		t.Fatal("partially created workspace was not rolled back")
	}
}

func TestPrepareHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Prepare(ctx, Config{WorkspaceDirectory: filepath.Join(t.TempDir(), "a"), OutboxDirectory: filepath.Join(t.TempDir(), "b")}); err == nil {
		t.Fatal("cancelled preparation accepted")
	}
}
