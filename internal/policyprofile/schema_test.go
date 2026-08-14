package policyprofile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func readDocumentedSchema(t *testing.T) []byte {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate policy profile package")
	}
	path := filepath.Join(filepath.Dir(file), "..", "..", "docs", "schema", "policy-profile.schema.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
