package capabilityhandoff

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestPrivateCapabilityPublishAndDelete(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	value, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	if err := store.Publish(context.Background(), "request-001", value); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "recovery-request-001.cap")
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v error=%v", info.Mode(), err)
	}
	body, _ := os.ReadFile(path)
	if string(body) != value.Reveal() {
		t.Fatal("published capability mismatch")
	}
	if err := store.Publish(context.Background(), "request-001", value); err == nil {
		t.Fatal("capability overwrite accepted")
	}
	if err := store.Delete(context.Background(), "request-001"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("capability file remained after deletion")
	}
}

func TestPrivateCapabilityStoreRejectsUnsafeRootsIDsAndSymlinks(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0o755)
	if _, err := New(root); err == nil {
		t.Fatal("non-private root accepted")
	}
	_ = os.Chmod(root, 0o700)
	store, _ := New(root)
	value, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	for _, id := range []string{"../escape", "/absolute", "", strings.Repeat("x", 129)} {
		if err := store.Publish(context.Background(), id, value); err == nil {
			t.Fatalf("unsafe id accepted: %q", id)
		}
	}
	target := filepath.Join(root, "target")
	_ = os.WriteFile(target, []byte("canary"), 0o600)
	_ = os.Symlink(target, filepath.Join(root, "recovery-symlink.cap"))
	if err := store.Publish(context.Background(), "symlink", value); err == nil {
		t.Fatal("symlink overwrite accepted")
	}
	if err := store.Delete(context.Background(), "symlink"); err == nil {
		t.Fatal("symlink deletion accepted")
	}
}

func TestCapabilityErrorsAndFormattingNeverContainBearer(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0o700)
	store, _ := New(root)
	value, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	_ = store.Publish(context.Background(), "same", value)
	err := store.Publish(context.Background(), "same", value)
	if err == nil || strings.Contains(err.Error(), value.Reveal()) {
		t.Fatal("error exposed bearer")
	}
}
