package scanquality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

func TestJavaScriptModuleEngineReportKeepsHashContextAndDropsKey(t *testing.T) {
	root := t.TempDir()
	canary := "PQC_JS_MODULE_SECRET_CANARY_85e7412dcb"
	constructor := `function Hmac(alg,key) {
this._alg = alg;
this._ipad = key.map(x => x ^ 0x36);
this._opad = key.map(x => x ^ 0x5c);
}
module.exports=Hmac;
`
	consumer := "var Legacy=require('./legacy');\nvar md5=require('create-hash/md5');\nnew Legacy(md5,'" + canary + "');\n"
	for name, body := range map[string]string{"legacy.js": constructor, "consumer.js": consumer} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "hmac-module-report", Name: "HMAC module report", Type: "repository"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].RuleID != "hmac" || r.Findings[0].Parameters == nil || r.Findings[0].Parameters.Digest != "MD5" || r.Classical.Status != model.Red || r.Status == model.Green {
		t.Fatal("incorrect HMAC policy/report result")
	}
	output := t.TempDir()
	jsonPath, htmlPath := filepath.Join(output, "report.json"), filepath.Join(output, "report.html")
	if err := report.JSON(jsonPath, r); err != nil {
		t.Fatal(err)
	}
	if err := report.HTML(htmlPath, r); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{jsonPath, htmlPath} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), canary) || strings.Contains(string(body), "create-hash/md5") {
			t.Fatal("private argument/raw module text entered report")
		}
		if !strings.Contains(string(body), "MD5") {
			t.Fatal("hash context absent from report")
		}
	}
}
