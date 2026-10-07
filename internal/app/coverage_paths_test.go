package app

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/model"
)

func TestRepositoryCLIOptInCoveragePathsStayLocal(t *testing.T) {
	root := filepath.Join(t.TempDir(), "source")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"main.go":         "package sample\n",
		"go.mod":          "module example.test/sample\n",
		"README.md":       "public documentation\n",
		"secret-token.md": "do not project this file name\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(t.TempDir(), "report")
	var stdout, stderr bytes.Buffer
	if err := Run(context.Background(), []string{"scan", "--coverage-paths", "--output", output, root}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "Local coverage paths (not part of signed report):") {
		t.Fatal("CLI did not label the local-only artifact")
	}
	detailBody, err := os.ReadFile(filepath.Join(output, "coverage-paths.json"))
	if err != nil {
		t.Fatal(err)
	}
	var detail model.LocalCoveragePaths
	if err := json.Unmarshal(detailBody, &detail); err != nil || detail.TotalSkipped != 3 || detail.TotalIgnored != 2 ||
		detail.Withheld != 1 || len(detail.Entries) != 2 || detail.Entries[0].Path != "README.md" ||
		detail.Entries[1].Path != "go.mod" || bytes.Contains(detailBody, []byte("secret-token")) {
		t.Fatal("CLI local coverage artifact changed or disclosed unsafe name")
	}
	jsonBody, _ := os.ReadFile(filepath.Join(output, "report.json"))
	htmlBody, _ := os.ReadFile(filepath.Join(output, "report.html"))
	if bytes.Contains(jsonBody, []byte("coverage-paths")) || bytes.Contains(jsonBody, []byte("secret-token")) ||
		!bytes.Contains(htmlBody, []byte(`href="coverage-paths.json"`)) || bytes.Contains(htmlBody, []byte("secret-token")) {
		t.Fatal("local path detail escaped into standard report")
	}
	if err := Run(context.Background(), []string{"scan", "--overwrite", "--output", output, root}, &stdout, &stderr); err == nil {
		t.Fatal("ordinary overwrite accepted a stale local coverage companion")
	}
	if err := Run(context.Background(), []string{"scan", "--coverage-paths", "--overwrite", "--output", output, root}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(t.TempDir(), "plain")
	if err := Run(context.Background(), []string{"scan", "--output", plain, root}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(plain, "coverage-paths.json")); !os.IsNotExist(err) {
		t.Fatal("ordinary scan wrote opt-in path detail")
	}
	plainHTML, _ := os.ReadFile(filepath.Join(plain, "report.html"))
	if bytes.Contains(plainHTML, []byte("coverage-paths.json")) {
		t.Fatal("ordinary report linked opt-in path detail")
	}
	if err := Run(context.Background(), []string{"scan", "--coverage-paths", "--output", filepath.Join(t.TempDir(), "file"), filepath.Join(root, "main.go")}, &stdout, &stderr); err == nil {
		t.Fatal("non-repository coverage-path request was accepted")
	}
}
