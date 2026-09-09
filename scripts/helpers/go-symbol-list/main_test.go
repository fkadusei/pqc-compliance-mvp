package main

import (
	"os"
	"reflect"
	"testing"
)

func TestNormalizeNamesSortsDeduplicatesAndRejectsEmpty(t *testing.T) {
	got, err := normalizeNames([]string{"runtime.main", "", "main.main", "runtime.main"})
	if err != nil || !reflect.DeepEqual(got, []string{"main.main", "runtime.main"}) {
		t.Fatalf("names=%v error=%v", got, err)
	}
	if _, err := normalizeNames(nil); err == nil {
		t.Fatal("empty symbol table accepted")
	}
}

func TestSymbolNamesRejectsUnsupportedFile(t *testing.T) {
	path := t.TempDir() + "/not-an-executable"
	if err := os.WriteFile(path, []byte("not an executable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := symbolNames(path); err == nil {
		t.Fatal("unsupported executable accepted")
	}
}
