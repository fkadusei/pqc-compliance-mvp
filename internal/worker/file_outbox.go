package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/example/pqcscan/internal/execution"
)

// FileOutbox is the local durable retry adapter. It stores complete signed
// submissions, never private keys, using private permissions and atomic rename.
type FileOutbox struct {
	directory  string
	maxEntries int
	maxFile    int64
	maxBytes   int64
}

func NewFileOutbox(directory string, maxEntries int) (*FileOutbox, error) {
	resources := DefaultResourcePolicy()
	resources.MaxOutboxEntries = maxEntries
	return NewFileOutboxWithPolicy(directory, resources)
}

func NewFileOutboxWithPolicy(directory string, resources ResourcePolicy) (*FileOutbox, error) {
	if err := resources.validate(); err != nil {
		return nil, err
	}
	absolute, err := filepath.Abs(strings.TrimSpace(directory))
	if err != nil {
		return nil, fmt.Errorf("worker outbox: resolve directory: %w", err)
	}
	info, err := os.Lstat(absolute)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(absolute, 0o700); err != nil {
			return nil, fmt.Errorf("worker outbox: create private directory: %w", err)
		}
		info, err = os.Lstat(absolute)
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("worker outbox: directory must be a private non-symlink directory")
	}
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, errors.New("worker outbox: resolve canonical directory")
	}
	canonicalInfo, err := os.Stat(canonical)
	if err != nil || !canonicalInfo.IsDir() || canonicalInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("worker outbox: canonical directory must remain private")
	}
	return &FileOutbox{directory: filepath.Clean(canonical), maxEntries: resources.MaxOutboxEntries,
		maxFile: resources.MaxOutboxFileBytes, maxBytes: resources.MaxOutboxBytes}, nil
}

func (outbox *FileOutbox) Pending(ctx context.Context) ([]execution.HybridResultSubmission, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(outbox.directory)
	if err != nil {
		return nil, fmt.Errorf("worker outbox: list pending results: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	total := int64(0)
	pendingCount := 0
	firstName := ""
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(entry.Name(), ".pending-") {
			path := filepath.Join(outbox.directory, entry.Name())
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("worker outbox: unsafe temporary entry %q", entry.Name())
			}
			if err := os.Remove(path); err != nil {
				return nil, fmt.Errorf("worker outbox: remove orphaned temporary entry %q: %w", entry.Name(), err)
			}
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".json") || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("worker outbox: unexpected entry %q", entry.Name())
		}
		info, err := entry.Info()
		if err != nil || info.Size() > outbox.maxFile || total > outbox.maxBytes-info.Size() {
			return nil, ErrOutboxLimit
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("worker outbox: result must be a private bounded regular file")
		}
		total += info.Size()
		pendingCount++
		if pendingCount > outbox.maxEntries {
			return nil, errors.New("worker outbox: pending result count exceeds configured maximum")
		}
		if firstName == "" {
			firstName = entry.Name()
		}
	}
	if firstName == "" {
		return nil, nil
	}
	body, err := readBoundedRegularFile(filepath.Join(outbox.directory, firstName), outbox.maxFile)
	if err != nil {
		return nil, err
	}
	submission, err := execution.ParseHybridResultSubmission(body)
	if err != nil {
		return nil, fmt.Errorf("worker outbox: invalid pending result %q: %w", firstName, err)
	}
	if firstName != outboxName(submission.Envelope.JobID, submission.IdempotencyKey) {
		return nil, fmt.Errorf("worker outbox: pending result %q has mismatched identity", firstName)
	}
	return []execution.HybridResultSubmission{submission}, nil
}

func (outbox *FileOutbox) Put(ctx context.Context, submission execution.HybridResultSubmission) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body, err := json.Marshal(submission)
	if err != nil {
		return fmt.Errorf("worker outbox: encode signed result: %w", err)
	}
	if int64(len(body)) > outbox.maxFile {
		return fmt.Errorf("worker outbox: %w", ErrOutboxLimit)
	}
	if _, err := execution.ParseHybridResultSubmission(body); err != nil {
		return fmt.Errorf("worker outbox: refuse invalid signed result: %w", err)
	}
	path := filepath.Join(outbox.directory, outboxName(submission.Envelope.JobID, submission.IdempotencyKey))
	if existing, err := readBoundedRegularFile(path, outbox.maxFile); err == nil {
		if bytes.Equal(existing, body) {
			return nil
		}
		return errors.New("worker outbox: signed-result identity already contains different content")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(outbox.directory)
	if err != nil {
		return fmt.Errorf("worker outbox: inspect capacity: %w", err)
	}
	if len(entries) >= outbox.maxEntries {
		return fmt.Errorf("worker outbox: %w", ErrOutboxLimit)
	}
	total := int64(0)
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || total > outbox.maxBytes-info.Size() {
			return errors.New("worker outbox: cannot establish safe storage usage")
		}
		total += info.Size()
	}
	if total > outbox.maxBytes-int64(len(body)) {
		return fmt.Errorf("worker outbox: %w", ErrOutboxLimit)
	}
	temporary, err := os.CreateTemp(outbox.directory, ".pending-*")
	if err != nil {
		return fmt.Errorf("worker outbox: create temporary result: %w", err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("worker outbox: protect temporary result: %w", err)
	}
	if _, err := temporary.Write(body); err != nil {
		temporary.Close()
		return fmt.Errorf("worker outbox: write temporary result: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("worker outbox: sync temporary result: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("worker outbox: close temporary result: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("worker outbox: publish pending result: %w", err)
	}
	return syncDirectory(outbox.directory)
}

func (outbox *FileOutbox) Delete(ctx context.Context, jobID, idempotencyKey string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path := filepath.Join(outbox.directory, outboxName(jobID, idempotencyKey))
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("worker outbox: inspect accepted result: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("worker outbox: refusing to delete non-regular result")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("worker outbox: delete accepted result: %w", err)
	}
	return syncDirectory(outbox.directory)
}

func outboxName(jobID, idempotencyKey string) string {
	digest := sha256.Sum256([]byte(jobID + "\x00" + idempotencyKey))
	return hex.EncodeToString(digest[:]) + ".json"
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || info.Size() > limit {
		return nil, errors.New("worker outbox: result must be a private bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm()&0o077 != 0 || openedInfo.Size() > limit {
		return nil, errors.New("worker outbox: result changed during private file validation")
	}
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("worker outbox: result exceeds storage limit")
	}
	return body, nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
