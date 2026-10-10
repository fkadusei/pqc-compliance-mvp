package governance_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreationFixtureHasNoProductImport(t *testing.T) {
	root := repositoryRoot(t)
	for _, dir := range []string{"cmd", "internal"} {
		if err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			body, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(body), `"github.com/example/pqcscan/internal/testsupport/creationfixture"`) {
				t.Errorf("test identity provisioner imported by product file %s", path)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
