package scanquality

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type resticGapSite struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	RuleID     string `json:"rule_id"`
	Method     string `json:"method"`
	Operation  string `json:"operation"`
	Confidence string `json:"confidence"`
}
type resticGapLedger struct {
	SchemaVersion    string          `json:"schema_version"`
	Repository       string          `json:"repository"`
	Commit           string          `json:"commit"`
	SnapshotSHA256   string          `json:"snapshot_sha256"`
	Authorship       string          `json:"authorship"`
	CountingUnit     string          `json:"counting_unit"`
	Scope            string          `json:"scope"`
	BaselineFindings int             `json:"baseline_findings"`
	ExpectedNewSites int             `json:"expected_new_sites"`
	Disagreement     string          `json:"disagreement"`
	Sites            []resticGapSite `json:"sites"`
}

func loadResticGapLedger(t *testing.T) resticGapLedger {
	t.Helper()
	var l resticGapLedger
	strictResticJSON(t, "testdata/restic_scanner_1_expected.json", &l)
	if l.SchemaVersion != "1.0.0" || l.Repository != "restic/restic" || l.Commit != resticCommit ||
		l.SnapshotSHA256 != resticSnapshotHash || l.BaselineFindings != 36 || l.ExpectedNewSites != 23 || len(l.Sites) != 23 ||
		!strings.Contains(l.Authorship, "before detector tuning") || !strings.Contains(l.Disagreement, "19 direct SHA-256") {
		t.Fatal("fixed source-site ledger identity changed")
	}
	return l
}

// Independent source inventory: standard Go parser and explicit source APIs,
// not the product detector/rule output. The literal frozen ledger is the oracle.
func TestResticScanner1FrozenSourceLedger(t *testing.T) {
	files, _ := inspectResticSource(t)
	ledger := loadResticGapLedger(t)
	apis := map[string]resticGapSite{
		"golang.org/x/crypto/scrypt.Key":                            {RuleID: "go-scrypt-source", Operation: "key-derivation", Confidence: "HIGH"},
		"golang.org/x/crypto/poly1305.Sum":                          {RuleID: "go-poly1305-source", Operation: "message-authentication", Confidence: "HIGH"},
		"golang.org/x/crypto/poly1305.Verify":                       {RuleID: "go-poly1305-source", Operation: "verification", Confidence: "HIGH"},
		"crypto/sha256.New":                                         {RuleID: "go-sha256-source", Operation: "unknown", Confidence: "LOW"},
		"crypto/sha256.Sum256":                                      {RuleID: "go-sha256-source", Operation: "hashing", Confidence: "HIGH"},
		"golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature": {RuleID: "go-openpgp-source", Operation: "verification", Confidence: "HIGH"},
	}
	var sites []resticGapSite
	for path, body := range files {
		if !strings.HasSuffix(path, ".go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, body, 0)
		if err != nil {
			t.Fatal("pinned Go source parse failed")
		}
		imports := map[string]string{}
		for _, spec := range file.Imports {
			p, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal("pinned import unavailable")
			}
			name := p[strings.LastIndex(p, "/")+1:]
			if spec.Name != nil {
				name = spec.Name.Name
			}
			imports[name] = p
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			root, ok := selector.X.(*ast.Ident)
			if !ok || root.Obj != nil {
				return true
			}
			method := imports[root.Name] + "." + selector.Sel.Name
			s, ok := apis[method]
			if !ok {
				return true
			}
			s.File, s.Line, s.Method = path, fset.Position(call.Pos()).Line, method
			sites = append(sites, s)
			return true
		})
	}
	sort.Slice(sites, func(i, j int) bool {
		if sites[i].File != sites[j].File {
			return sites[i].File < sites[j].File
		}
		return sites[i].Line < sites[j].Line
	})
	if !reflect.DeepEqual(sites, ledger.Sites) {
		t.Fatal("frozen expected source locations disagree with pinned bytes")
	}
}
