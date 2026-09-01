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
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestProductionIdentityActivationRealBrowserAndPublicDenial(t *testing.T) {
	browser := os.Getenv("PQC_ACTIVATION_BROWSER_BINARY")
	if !filepath.IsAbs(browser) {
		t.Skip("set PQC_ACTIVATION_BROWSER_BINARY")
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	workflow := &activationWorkflowStub{result: validActivationHandlerResult(now)}
	type requestMetadata struct {
		method, origin, fetchSite, mediaType, path string
		length                                     int64
	}
	var metadataMu sync.Mutex
	var metadata []requestMetadata
	handler, err := NewProductionIdentityActivationHandler(ProductionIdentityActivationHandlerConfig{
		SchemaVersion: ProductionIdentityActivationHandlerSchemaVersion, PrivateOrigin: "https://placeholder.invalid",
		OrganizationID: "org-001", PrivateOnly: true, MaximumConcurrent: 2}, workflow, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	privateMux := http.NewServeMux()
	privateMux.HandleFunc("/__test/activation", func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("X-Content-Type-Options", "nosniff")
		writer.Header().Set("X-Frame-Options", "DENY")
		writer.Header().Set("Referrer-Policy", "same-origin")
		writer.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		_, _ = fmt.Fprint(writer, `<!doctype html><html><body><form method="post" action="`+
			ProductionIdentityActivationPath+`"><label>Activation token<input type="password" name="activation_token" autocomplete="off"></label><button type="submit">Activate</button></form></body></html>`)
	})
	privateMux.HandleFunc(ProductionIdentityActivationPath, func(writer http.ResponseWriter, request *http.Request) {
		metadataMu.Lock()
		metadata = append(metadata, requestMetadata{method: request.Method, origin: request.Header.Get("Origin"),
			fetchSite: request.Header.Get("Sec-Fetch-Site"), mediaType: request.Header.Get("Content-Type"),
			path: request.URL.Path, length: request.ContentLength})
		metadataMu.Unlock()
		handler.ServeHTTP(writer, request)
	})
	private := newQuietActivationTLSServer(privateMux)
	defer private.Close()
	handler.config.PrivateOrigin = private.URL
	public := newQuietActivationTLSServer(http.NotFoundHandler())
	defer public.Close()
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	command := exec.Command("/opt/homebrew/opt/node@24/bin/node", filepath.Join(root, "web", "tooling", "qualify-production-activation.mjs"))
	command.Dir = filepath.Join(root, "web")
	command.Env = append(os.Environ(), "PQC_ACTIVATION_PRIVATE_ORIGIN="+private.URL,
		"PQC_ACTIVATION_PUBLIC_ORIGIN="+public.URL, "PQC_ACTIVATION_BROWSER_BINARY="+browser,
		"PQC_ACTIVATION_TOKEN="+capability.Reveal())
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("browser qualification failed: %v output=%s metadata=%+v", err, output, metadata)
	}
	if strings.Contains(string(output), capability.Reveal()) || !strings.Contains(string(output), `"activation":204`) ||
		!strings.Contains(string(output), `"replay":401`) || workflow.calls != 2 {
		t.Fatalf("browser qualification incomplete: %s calls=%d", output, workflow.calls)
	}
}

func newQuietActivationTLSServer(handler http.Handler) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	return server
}
