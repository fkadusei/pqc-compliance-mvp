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

func TestManagedAcceptedReviewHasNoProductCaller(t *testing.T) {
	root := repositoryRoot(t)
	allowed := map[string]bool{"internal/storage/postgres/review_snapshot.go": true, "internal/storage/postgres/current_job_selection.go": true,
		"internal/storage/postgres/accepted_hybrid.go": true, "internal/storage/postgres/managed_accepted_review.go": true}
	names := map[string]bool{"CheckManagedAcceptedReview": true, "withReadOnlyReviewSnapshot": true, "checkCurrentManagedSelectionSnapshot": true, "checkAcceptedHybridSnapshot": true}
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
				if id, ok := n.(*ast.Ident); ok && names[id.Name] {
					t.Errorf("dormant review core consumed by %s", rel)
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

func TestManagedAcceptedReviewUsesOneSnapshotAndBothCores(t *testing.T) {
	path := filepath.Join(repositoryRoot(t), "internal/storage/postgres/managed_accepted_review.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var wrapper *ast.FuncDecl
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == "CheckManagedAcceptedReview" {
			wrapper = f
		}
	}
	if wrapper == nil {
		t.Fatal("missing composed checkpoint")
	}
	count := 0
	ast.Inspect(wrapper.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if s, ok := call.Fun.(*ast.SelectorExpr); ok {
			if s.Sel.Name == "BeginTx" || s.Sel.Name == "CheckCurrentManagedJobSelection" || s.Sel.Name == "CheckAcceptedHybridResult" {
				t.Fatal("nested/standalone snapshot call")
			}
			if s.Sel.Name == "withReadOnlyReviewSnapshot" {
				count++
				if len(call.Args) != 3 {
					t.Fatal("changed snapshot shape")
				}
				fn, ok := call.Args[2].(*ast.FuncLit)
				if !ok || fn.Type.Params.NumFields() != 3 {
					t.Fatal("missing snapshot callback")
				}
				wantCtx, wantTx, wantTime := fn.Type.Params.List[0].Names[0].Name, fn.Type.Params.List[1].Names[0].Name, fn.Type.Params.List[2].Names[0].Name
				seen := []string{}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					c, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					name, ok := c.Fun.(*ast.Ident)
					if !ok {
						return true
					}
					if name.Name == "checkCurrentManagedSelectionSnapshot" || name.Name == "checkAcceptedHybridSnapshot" {
						seen = append(seen, name.Name)
						for _, arg := range []struct {
							pos  int
							name string
						}{{0, wantCtx}, {1, wantTx}, {len(c.Args) - 1, wantTime}} {
							id, ok := c.Args[arg.pos].(*ast.Ident)
							if !ok || id.Name != arg.name {
								t.Fatal("cores do not share context/transaction/clock")
							}
						}
					}
					return true
				})
				if len(seen) != 2 || seen[0] != "checkCurrentManagedSelectionSnapshot" || seen[1] != "checkAcceptedHybridSnapshot" {
					t.Fatal("missing/reordered review cores")
				}
			}
		}
		return true
	})
	if count != 1 {
		t.Fatal("expected exactly one snapshot")
	}
}
