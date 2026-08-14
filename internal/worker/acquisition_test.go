package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/execution"
)

type sourceFunc func(context.Context, execution.RepositoryTarget, string) (string, string, error)

func (function sourceFunc) Materialize(ctx context.Context, target execution.RepositoryTarget, destination string) (string, string, error) {
	return function(ctx, target, destination)
}

func TestWorkspaceAcquirerMaterializesExactTargetAndCleans(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	target := execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "example/payments", Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40)}
	acquirer, err := NewWorkspaceAcquirer(root, sourceFunc(func(_ context.Context, received execution.RepositoryTarget, destination string) (string, string, error) {
		if received != target || filepath.Dir(destination) == root {
			t.Fatalf("provider received wrong authority or non-isolated destination: target=%+v destination=%s", received, destination)
		}
		if err := os.WriteFile(filepath.Join(destination, "main.go"), []byte("package main"), 0o600); err != nil {
			return "", "", err
		}
		return received.RepositoryID, received.CommitSHA, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	result, err := acquirer.Acquire(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Dir(result.Path)
	if _, err := os.Stat(filepath.Join(result.Path, "main.go")); err != nil {
		t.Fatal(err)
	}
	if err := result.Cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(workspace); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace survived cleanup: %v", err)
	}
	if err := result.Cleanup(); err != nil {
		t.Fatalf("cleanup is not idempotent: %v", err)
	}
}

func TestWorkspaceAcquirerRejectsProviderIdentityAndUnsafePath(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	target := execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "example/payments", CommitSHA: strings.Repeat("a", 40)}
	t.Run("identity", func(t *testing.T) {
		acquirer, err := NewWorkspaceAcquirer(root, sourceFunc(func(_ context.Context, _ execution.RepositoryTarget, _ string) (string, string, error) {
			return "example/other", strings.Repeat("b", 40), nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := acquirer.Acquire(t.Context(), target); err == nil || !strings.Contains(err.Error(), "outside the authorized target") {
			t.Fatalf("provider substitution error=%v", err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		outside := t.TempDir()
		acquirer, err := NewWorkspaceAcquirer(root, sourceFunc(func(_ context.Context, _ execution.RepositoryTarget, destination string) (string, string, error) {
			if err := os.Remove(destination); err != nil {
				return "", "", err
			}
			if err := os.Symlink(outside, destination); err != nil {
				return "", "", err
			}
			return target.RepositoryID, target.CommitSHA, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := acquirer.Acquire(t.Context(), target); err == nil || !strings.Contains(err.Error(), "unsafe path") {
			t.Fatalf("provider symlink error=%v", err)
		}
		if _, err := os.Stat(outside); err != nil {
			t.Fatalf("cleanup followed provider symlink: %v", err)
		}
	})
}

func TestWorkspaceAcquirerEnforcesGenericPostMaterializationQuota(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	resources := DefaultResourcePolicy()
	resources.MaxWorkspaceFiles = 1
	resources.MaxWorkspaceFile = 4
	resources.MaxWorkspaceBytes = 4
	target := execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "example/payments", CommitSHA: strings.Repeat("a", 40)}
	acquirer, err := NewWorkspaceAcquirerWithPolicy(root, sourceFunc(func(_ context.Context, _ execution.RepositoryTarget, destination string) (string, string, error) {
		if err := os.WriteFile(filepath.Join(destination, "oversized"), []byte("12345"), 0o600); err != nil {
			return "", "", err
		}
		return target.RepositoryID, target.CommitSHA, nil
	}), resources)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquirer.Acquire(t.Context(), target); !errors.Is(err, ErrWorkspaceLimit) {
		t.Fatalf("workspace quota error=%v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("quota-rejected workspace survived: entries=%v error=%v", entries, err)
	}
}

func TestWorkspaceAcquirerBoundsProviderCreatedDirectories(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	resources := DefaultResourcePolicy()
	resources.MaxWorkspaceFiles = 1
	target := execution.RepositoryTarget{IntegrationID: "github-001", RepositoryID: "example/payments", CommitSHA: strings.Repeat("a", 40)}
	acquirer, err := NewWorkspaceAcquirerWithPolicy(root, sourceFunc(func(_ context.Context, _ execution.RepositoryTarget, destination string) (string, string, error) {
		if err := os.MkdirAll(filepath.Join(destination, "empty", "nested"), 0o700); err != nil {
			return "", "", err
		}
		return target.RepositoryID, target.CommitSHA, nil
	}), resources)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquirer.Acquire(t.Context(), target); !errors.Is(err, ErrWorkspaceLimit) {
		t.Fatalf("workspace directory quota error=%v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("directory-quota-rejected workspace survived: entries=%v error=%v", entries, err)
	}
}
