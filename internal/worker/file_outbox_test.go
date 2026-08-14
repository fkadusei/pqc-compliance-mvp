package worker

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/execution"
)

func TestFileOutboxPersistsExactPrivateSubmission(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	if _, err := fixture.runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	submission := fixture.control.submissions[0]
	directory := filepath.Join(t.TempDir(), "outbox")
	outbox, err := NewFileOutbox(directory, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.Put(t.Context(), submission); err != nil {
		t.Fatal(err)
	}
	if err := outbox.Put(t.Context(), submission); err != nil {
		t.Fatalf("exact put is not idempotent: %v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("outbox entries=%v error=%v", entries, err)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("outbox file mode=%o", info.Mode().Perm())
	}
	if err := os.WriteFile(filepath.Join(directory, ".pending-crash"), []byte("incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	pending, err := outbox.Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].IdempotencyKey != submission.IdempotencyKey {
		t.Fatalf("unexpected pending results: %+v", pending)
	}
	if err := outbox.Delete(t.Context(), submission.Envelope.JobID, submission.IdempotencyKey); err != nil {
		t.Fatal(err)
	}
	if pending, err := outbox.Pending(t.Context()); err != nil || len(pending) != 0 {
		t.Fatalf("accepted result survived: pending=%v error=%v", pending, err)
	}
}

func TestFileOutboxRejectsUnsafeDirectoryAndEntries(t *testing.T) {
	public := filepath.Join(t.TempDir(), "public")
	if err := os.Mkdir(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileOutbox(public, 4); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("public directory error=%v", err)
	}
	private := filepath.Join(t.TempDir(), "private")
	outbox, err := NewFileOutbox(private, 4)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(private, "unexpected.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := outbox.Pending(t.Context()); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("symlink entry error=%v", err)
	}
	if body, err := os.ReadFile(outside); err != nil || string(body) != "secret" {
		t.Fatalf("outbox followed or changed external file: body=%q error=%v", body, err)
	}
	if err := os.Remove(filepath.Join(private, "unexpected.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(private, ".pending-orphan"), []byte("incomplete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pending, err := outbox.Pending(t.Context()); err != nil || len(pending) != 0 {
		t.Fatalf("orphaned temporary result was not safely discarded: pending=%v error=%v", pending, err)
	}
	if _, err := os.Stat(filepath.Join(private, ".pending-orphan")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphaned temporary result still exists: %v", err)
	}
	publicResult := filepath.Join(private, strings.Repeat("a", 64)+".json")
	if err := os.WriteFile(publicResult, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := outbox.Pending(t.Context()); err == nil || !strings.Contains(err.Error(), "private bounded") {
		t.Fatalf("public pending result error=%v", err)
	}
	if err := os.Remove(publicResult); err != nil {
		t.Fatal(err)
	}
	if err := outbox.Delete(t.Context(), "missing", strings.Repeat("i", 32)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing delete error=%v", err)
	}
}

func TestFileOutboxEnforcesConfiguredByteQuota(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	if _, err := fixture.runner.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	resources := DefaultResourcePolicy()
	resources.MaxOutboxFileBytes = 1024
	resources.MaxOutboxBytes = 1024
	outbox, err := NewFileOutboxWithPolicy(filepath.Join(t.TempDir(), "outbox"), resources)
	if err != nil {
		t.Fatal(err)
	}
	if err := outbox.Put(t.Context(), fixture.control.submissions[0]); !errors.Is(err, ErrOutboxLimit) {
		t.Fatalf("outbox byte quota error=%v", err)
	}
}
