package model

import (
	"strings"
	"testing"
)

func TestValidLocalCoveragePath(t *testing.T) {
	for _, path := range []string{"README.md", "docker/README.md", "go.mod", ".github/workflows/tests.yml", "a-b/c_1.go"} {
		if !ValidLocalCoveragePath(path) {
			t.Fatalf("safe path rejected: %q", path)
		}
	}
	for _, path := range []string{"", ".", "../escape.md", "a/../escape.md", "/absolute.md", "a//b.md", "a\\b.md", "a b.md", "unicodé.md", "secret-token.md", "private_key.txt", "passwords.md", "ghp_example.md", "AKIAexample.md"} {
		if ValidLocalCoveragePath(path) {
			t.Fatalf("unsafe local coverage path admitted: %q", path)
		}
	}
	if ValidLocalCoveragePath(strings.Repeat("a", 193)) {
		t.Fatal("oversized local coverage path admitted")
	}
}

func FuzzValidLocalCoveragePath(f *testing.F) {
	for _, seed := range []string{"README.md", "../escape", "a/b.md", "secret-token.md", "a\x00b.md"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if ValidLocalCoveragePath(path) && (len(path) == 0 || len(path) > 192 || path[0] == '/' || path == "." || path == "..") {
			t.Fatal("invalid path admitted")
		}
	})
}
