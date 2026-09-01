//go:build browser_integration

package webbff

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestProductionManagedUserRealBrowserAndPublicPlaneClosure(t *testing.T) {
	browser := os.Getenv("PQC_MANAGED_USER_BROWSER_BINARY")
	if !filepath.IsAbs(browser) {
		t.Skip("set PQC_MANAGED_USER_BROWSER_BINARY")
	}
	harness := newManagedUserHandlerHarness(t, []webaccess.Role{webaccess.RoleSecurityAnalyst})
	routes, _ := ProductionLocalRoutes(managedBinding(identityprofile.PlaneUser))
	userMux, err := NewPublicProductionManagedUserMux(routes, harness.handler)
	if err != nil {
		t.Fatal(err)
	}
	root := http.NewServeMux()
	root.HandleFunc("/app", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(writer, "<!doctype html><title>PQCScan user</title>")
	})
	root.Handle("/", userMux)
	server := httptest.NewUnstartedServer(root)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	harness.handler.config.PublicOrigin = server.URL
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalUserActivation)
	password := "managed user browser password canary 2026"
	_, file, _, _ := runtime.Caller(0)
	repositoryRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	command := exec.Command("/opt/homebrew/opt/node@24/bin/node",
		filepath.Join(repositoryRoot, "web", "tooling", "qualify-production-managed-user.mjs"))
	command.Dir = filepath.Join(repositoryRoot, "web")
	command.Env = append(os.Environ(), "PQC_MANAGED_USER_ORIGIN="+server.URL,
		"PQC_MANAGED_USER_BROWSER_BINARY="+browser, "PQC_MANAGED_USER_ACTIVATION="+capability.Reveal(),
		"PQC_MANAGED_USER_PASSWORD="+password)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("managed-user browser qualification failed: %v output=%s", err, output)
	}
	if strings.Contains(string(output), capability.Reveal()) || strings.Contains(string(output), password) ||
		!strings.Contains(string(output), `"activation":303`) || !strings.Contains(string(output), `"loginSession":200`) ||
		!strings.Contains(string(output), `"publicDenied":404`) {
		t.Fatalf("managed-user browser qualification incomplete: %s", output)
	}
}
