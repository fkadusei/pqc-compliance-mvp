//go:build browser_integration

package webbff

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestProductionRecoveryRealBrowserAndPublicDenial(t *testing.T) {
	browser := os.Getenv("PQC_RECOVERY_BROWSER_BINARY")
	if !filepath.IsAbs(browser) {
		t.Skip("set PQC_RECOVERY_BROWSER_BINARY")
	}
	beginHarness, completeHarness := newRecoveryHandlerHarness(t), newRecoveryHandlerHarness(t)
	privateMux := http.NewServeMux()
	privateMux.HandleFunc("/__test/recovery/begin", func(writer http.ResponseWriter, request *http.Request) {
		setBrowserHarnessCookies(writer, beginHarness)
		writeBrowserHarnessForm(writer, "/admin/local-managed/recovery/begin", beginHarness.form, []string{"current_password"})
	})
	privateMux.HandleFunc("/__test/recovery/complete", func(writer http.ResponseWriter, request *http.Request) {
		setBrowserHarnessCookies(writer, completeHarness)
		writeBrowserHarnessForm(writer, "/auth/local-managed/recovery/complete", completeHarness.form,
			[]string{"recovery_token", "new_password", "confirm_password"})
	})
	privateMux.Handle("/admin/local-managed/recovery/begin", beginHarness.handler)
	privateMux.Handle("/auth/local-managed/recovery/complete", completeHarness.handler)
	private := httptest.NewTLSServer(privateMux)
	defer private.Close()
	public := httptest.NewTLSServer(http.NotFoundHandler())
	defer public.Close()
	beginHarness.handler.config.PublicOrigin = private.URL
	completeHarness.handler.config.PublicOrigin = private.URL
	recovery, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	command := exec.Command("/opt/homebrew/opt/node@24/bin/node", filepath.Join(root, "web", "tooling", "qualify-production-recovery.mjs"))
	command.Dir = filepath.Join(root, "web")
	command.Env = append(os.Environ(), "PQC_RECOVERY_PRIVATE_ORIGIN="+private.URL, "PQC_RECOVERY_PUBLIC_ORIGIN="+public.URL,
		"PQC_RECOVERY_BROWSER_BINARY="+browser, "PQC_RECOVERY_CURRENT_PASSWORD=current production browser password 2026",
		"PQC_RECOVERY_NEW_PASSWORD=new production browser password 2026", "PQC_RECOVERY_TOKEN="+recovery.Reveal())
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("browser qualification failed: %v output=%s", err, output)
	}
	if !strings.Contains(string(output), `"begin":204`) || !beginHarness.sessions.authorized || !completeHarness.workflow.recoverySeen {
		t.Fatalf("browser qualification incomplete: %s", output)
	}
}

func setBrowserHarnessCookies(writer http.ResponseWriter, harness recoveryHandlerHarness) {
	for _, cookie := range []*http.Cookie{
		{Name: localFormCookieName, Value: harness.binding, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode},
		{Name: sessionCookieName, Value: harness.session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode},
		{Name: csrfCookieName, Value: harness.csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode},
	} {
		http.SetCookie(writer, cookie)
	}
}

func writeBrowserHarnessForm(writer http.ResponseWriter, action, token string, fields []string) {
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Referrer-Policy", "same-origin")
	_, _ = fmt.Fprintf(writer, `<!doctype html><form method="post" action="%s"><input type="hidden" name="form_token" value="%s">`, action, token)
	for _, field := range fields {
		_, _ = fmt.Fprintf(writer, `<input type="password" name="%s">`, field)
	}
	_, _ = fmt.Fprint(writer, `<button type="submit">Submit</button></form>`)
}
