package controller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileTokenSourceIsPrivateAndRotating(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "token")
	first, second := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if err := os.WriteFile(path, []byte(first+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := NewFileTokenSource(path)
	if err != nil {
		t.Fatal(err)
	}
	if token, err := source(t.Context()); err != nil || token != first {
		t.Fatalf("token=%q error=%v", token, err)
	}
	if err := os.WriteFile(path, []byte(second+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if token, err := source(t.Context()); err != nil || token != second {
		t.Fatalf("rotated token=%q error=%v", token, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := source(t.Context()); err == nil {
		t.Fatal("public token file accepted after rotation")
	}
}

func TestFileTokenSourceRejectsSymlinkAndInvalidMaterial(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, []byte(strings.Repeat("a", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileTokenSource(link); err == nil {
		t.Fatal("symlink accepted")
	}
	for name, body := range map[string]string{"short": "short", "whitespace": strings.Repeat("a", 32) + " value", "multiline": strings.Repeat("a", 32) + "\nother"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(directory, name)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewFileTokenSource(path); err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}
}
