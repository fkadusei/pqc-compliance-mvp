package repository

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/classical"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/detector"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

const jsRepositoryHMAC = `function Hmac(alg,key) {
this._alg = alg;
this._ipad = key.map(x => x ^ 0x36);
this._opad = key.map(x => x ^ 0x5c);
}
module.exports=Hmac;
`

func TestRepositoryJavaScriptModuleHMACPolicyAndEvidence(t *testing.T) {
	root := t.TempDir()
	writeJSFixture(t, root, "legacy.js", jsRepositoryHMAC)
	writeJSFixture(t, root, "consumer.js", "var Legacy=require('./legacy');\nvar md5=require('create-hash/md5');\nnew Legacy(md5,'JS_HMAC_KEY_CANARY_658431');\n")
	db, _ := cryptodb.Load()
	r := (Scanner{DB: db}).Scan(t.Context(), scanner.Target{Path: root})
	if len(r.Errors) != 0 || len(r.Findings) != 1 || r.Findings[0].RuleID != "hmac" || r.Findings[0].Location.Line != 3 {
		t.Fatalf("unexpected HMAC result: %+v", r)
	}
	encoded, _ := json.Marshal(r)
	if strings.Contains(string(encoded), "JS_HMAC_KEY_CANARY") || strings.Contains(string(encoded), "create-hash/md5") {
		t.Fatal("key or untrusted raw module specifier escaped")
	}
	evaluated := (classical.NISTBaseline{}).Evaluate(r.Findings, r.Coverage, len(r.Errors))
	if evaluated.Classical.Status != model.Red || evaluated.Findings[0].Parameters == nil || evaluated.Findings[0].Parameters.Digest != "MD5" || evaluated.Findings[0].Classical.Operation != model.OperationMessageAuthentication {
		t.Fatalf("HMAC-MD5 context lost: %+v", evaluated)
	}
}

func TestRepositoryJavaScriptModulesCannotReadExcludedOrPrivateSources(t *testing.T) {
	for _, kind := range []string{"private-marker", "skipped-directory", "inside-symlink", "outside-symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			spec := "./legacy"
			switch kind {
			case "private-marker":
				writeJSFixture(t, root, "legacy.js", jsRepositoryHMAC+"-----BEGIN PRIVATE KEY-----\nJS_PRIVATE_BODY_CANARY_98246\n-----END PRIVATE KEY-----\n")
			case "skipped-directory":
				spec = "./node_modules/legacy"
				writeJSFixture(t, root, "node_modules/legacy.js", jsRepositoryHMAC)
			case "inside-symlink":
				writeJSFixture(t, root, "source.txt", jsRepositoryHMAC)
				if err := os.Symlink(filepath.Join(root, "source.txt"), filepath.Join(root, "legacy.js")); err != nil {
					t.Skip("symlink unavailable")
				}
			case "outside-symlink":
				outside := t.TempDir()
				writeJSFixture(t, outside, "legacy.js", jsRepositoryHMAC)
				if err := os.Symlink(filepath.Join(outside, "legacy.js"), filepath.Join(root, "legacy.js")); err != nil {
					t.Skip("symlink unavailable")
				}
			}
			writeJSFixture(t, root, "consumer.js", "var Legacy=require('"+spec+"');\nnew Legacy('sha256',key);\n")
			db, _ := cryptodb.Load()
			r := (Scanner{DB: db}).Scan(t.Context(), scanner.Target{Path: root})
			for _, f := range r.Findings {
				if f.RuleID == "hmac" && f.Location.File == "consumer.js" {
					t.Fatalf("excluded input authorized module inference: %+v", f)
				}
			}
			encoded, _ := json.Marshal(r)
			if strings.Contains(string(encoded), "JS_PRIVATE_BODY_CANARY") {
				t.Fatal("private body entered source snapshot or result")
			}
			if strings.Contains(kind, "symlink") && r.Coverage.FilesFailed == 0 {
				t.Fatal("symlink did not lower coverage")
			}
		})
	}
}

func TestRepositoryJavaScriptSnapshotBudgetsLowerCoverage(t *testing.T) {
	for _, kind := range []string{"files", "bytes", "tokens", "aggregate-tokens"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			switch kind {
			case "files":
				for i := 0; i <= detector.MaxJavaScriptModuleFiles; i++ {
					writeJSFixture(t, root, "sample"+strconv.Itoa(i)+".js", "// bounded empty file\n")
				}
			case "bytes":
				for i := 0; i < 5; i++ {
					writeJSFixture(t, root, "sample"+strconv.Itoa(i)+".js", strings.Repeat("/*"+strings.Repeat("x", 480*1024)+"*/\n", 4))
				}
			case "tokens":
				writeJSFixture(t, root, "sample.js", strings.Repeat("x;", 65536))
			case "aggregate-tokens":
				for i := 0; i < 9; i++ {
					writeJSFixture(t, root, "tokens"+strconv.Itoa(i)+".js", strings.Repeat("x;", 16000))
				}
			}
			db, _ := cryptodb.Load()
			r := (Scanner{DB: db}).Scan(t.Context(), scanner.Target{Path: root})
			if len(r.Errors) == 0 || r.Coverage.FilesFailed == 0 || r.Coverage.Complete() {
				t.Fatal("semantic snapshot overflow treated as full coverage")
			}
			if r.Coverage.FilesScanned+r.Coverage.FilesFailed != r.Coverage.FilesDiscovered {
				t.Fatal("semantic failure double-counted successful coverage")
			}
			if kind == "aggregate-tokens" && r.Coverage.FilesScanned != 0 {
				t.Fatal("failed context retained successfully-scanned claims")
			}
		})
	}
}

func writeJSFixture(t *testing.T, root, name, source string) {
	t.Helper()
	target := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
}
