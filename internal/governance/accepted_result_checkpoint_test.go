package governance_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestAcceptedResultCheckpointHasNoProductCaller(t *testing.T) {
	root := repositoryRoot(t)
	allowed := map[string]bool{"internal/execution/accepted_hybrid.go": true, "internal/storage/postgres/accepted_hybrid.go": true}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if allowed[filepath.ToSlash(rel)] {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if selector, ok := n.(*ast.SelectorExpr); ok && (selector.Sel.Name == "CheckAcceptedHybridResult" || selector.Sel.Name == "RevalidateAcceptedHybrid") {
					t.Errorf("dormant checkpoint consumed by %s", rel)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
