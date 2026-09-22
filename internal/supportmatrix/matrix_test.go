package supportmatrix

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

func TestMatrixEvidenceAndRulesetReferencesExist(t *testing.T) {
	m, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	db, err := cryptodb.Load()
	if err != nil || m.RulesetVersion != db.Version {
		t.Fatal("matrix ruleset version drift")
	}
	root := filepath.Join("..", "..")
	for _, p := range m.Profiles {
		for _, source := range p.SourceFiles {
			info, err := os.Lstat(filepath.Join(root, source))
			if err != nil || !info.Mode().IsRegular() {
				t.Fatalf("missing/nonregular source %s", source)
			}
		}
		for _, evidence := range p.TestEvidence {
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, evidence.Path), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == evidence.Symbol {
					found = true
				}
			}
			if !found {
				t.Fatalf("unresolved test reference %+v", evidence)
			}
		}
	}
}

func TestMatrixDoesNotPermitUnsupportedQualificationClaims(t *testing.T) {
	for _, mutation := range []func(*Matrix){
		func(m *Matrix) { m.Profiles[0].Status = "production-qualified" },
		func(m *Matrix) { m.Profiles[0].Quality = "measured" },
		func(m *Matrix) { m.Profiles[0].Limitations = nil },
		func(m *Matrix) { m.Profiles[0].SourceFiles = []string{"../secret"} },
		func(m *Matrix) { m.Profiles[1].ID = m.Profiles[0].ID },
		func(m *Matrix) { m.SchemaVersion = "2.0.0" },
	} {
		m, _ := Current()
		mutation(&m)
		if Validate(m) == nil {
			t.Fatal("invalid or unsupported qualification accepted")
		}
	}
	m, _ := Current()
	m.Profiles[0].Limitations[0] = "changed"
	fresh, _ := Current()
	if fresh.Profiles[0].Limitations[0] == "changed" {
		t.Fatal("shared mutable catalog")
	}
}

func TestMatrixMarkdownMatchesPublishedReference(t *testing.T) {
	m, err := Current()
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../../docs/SCANNER_SUPPORT_MATRIX.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != Markdown(m) {
		t.Fatal("support matrix markdown drift: regenerate using pqcscan capabilities")
	}
}

func TestMatrixCoversAllRepositoryExtensions(t *testing.T) {
	m, _ := Current()
	covered := map[string]bool{}
	for _, p := range m.Profiles {
		for _, ext := range p.Extensions {
			covered[ext] = true
		}
	}
	file, err := parser.ParseFile(token.NewFileSet(), "../scanner/repository/repository.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			v, ok := spec.(*ast.ValueSpec)
			if !ok || len(v.Names) != 1 || v.Names[0].Name != "extensions" {
				continue
			}
			found = true
			lit := v.Values[0].(*ast.CompositeLit)
			for _, entry := range lit.Elts {
				key := entry.(*ast.KeyValueExpr).Key.(*ast.BasicLit).Value
				ext := strings.Trim(key, "\"")
				if !covered[ext] {
					t.Errorf("recognized extension missing from matrix: %s", ext)
				}
			}
		}
	}
	if !found {
		t.Fatal("repository extension registry not found; review coverage mapping")
	}
}
