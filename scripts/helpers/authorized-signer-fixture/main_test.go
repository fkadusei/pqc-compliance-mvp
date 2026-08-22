package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWritePrivateFilePublishesExactPrivateContent(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "authority.json")
	if err := writePrivateFile(path, []byte(`{"schema_version":"1.0.0"}`)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("authority mode=%v", info.Mode())
	}
	if err := writePrivateFile(path, []byte(`{}`)); err == nil {
		t.Fatal("fixture overwrote existing authority")
	}
}

func TestWritePrivateFileRejectsPublicDirectory(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateFile(filepath.Join(parent, "authority.json"), []byte(`{}`)); err == nil {
		t.Fatal("fixture accepted public output directory")
	}
}
