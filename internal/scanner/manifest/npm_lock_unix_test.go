//go:build darwin || linux

package manifest

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/scanner"
)

func TestLockfileFIFORejectedBeforeOpen(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "package-lock.json")
	if err := syscall.Mkfifo(p, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan scanner.Result, 1)
	go func() { done <- (Scanner{}).Scan(t.Context(), scanner.Target{Path: root}) }()
	select {
	case result := <-done:
		if len(result.Errors) != 1 || result.Coverage.ManifestsFailed != 1 || len(result.Components) != 0 {
			t.Fatal("nonregular manifest accepted")
		}
	case <-time.After(time.Second):
		if f, err := os.OpenFile(p, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		t.Fatal("manifest open blocked on FIFO")
	}
}
