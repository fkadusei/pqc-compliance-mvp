package webapp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStaticHandlerServesOnlyReviewedInMemoryRoutes(t *testing.T) {
	root := staticFixture(t)
	handler, err := LoadStatic(StaticConfig{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("substituted"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, method, body, cache string
		status                    int
	}{
		{path: "/", method: http.MethodGet, status: 200, body: "dashboard-index", cache: "no-store"},
		{path: "/assets", method: http.MethodGet, status: 200, body: "dashboard-index", cache: "no-store"},
		{path: "/assets/payments-api", method: http.MethodGet, status: 200, body: "dashboard-index", cache: "no-store"},
		{path: "/assets/app-abc.js", method: http.MethodGet, status: 200, body: "javascript-body", cache: "immutable"},
		{path: "/unknown", method: http.MethodGet, status: 404},
		{path: "/", method: http.MethodPost, status: 400},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status || (test.body != "" && !strings.Contains(response.Body.String(), test.body)) || (test.cache != "" && !strings.Contains(response.Header().Get("Cache-Control"), test.cache)) {
			t.Fatalf("path=%s method=%s status=%d body=%q cache=%q", test.path, test.method, response.Code, response.Body.String(), response.Header().Get("Cache-Control"))
		}
		for _, header := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"} {
			if response.Header().Get(header) == "" {
				t.Fatalf("path=%s missing %s", test.path, header)
			}
		}
	}
}

func TestStaticLoaderRejectsUnsafeTreesAndBounds(t *testing.T) {
	root := staticFixture(t)
	if err := os.WriteFile(filepath.Join(root, "unexpected.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStatic(StaticConfig{Root: root}); err == nil {
		t.Fatal("unexpected file accepted")
	}
	if err := os.Remove(filepath.Join(root, "unexpected.txt")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(root, "index.html"), filepath.Join(root, "assets", "link.js")); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadStatic(StaticConfig{Root: root}); err == nil {
			t.Fatal("symbolic link accepted")
		}
	}
	if _, err := LoadStatic(StaticConfig{Root: "relative"}); err == nil {
		t.Fatal("relative root accepted")
	}
}

func TestBuiltDashboardBundle(t *testing.T) {
	root := strings.TrimSpace(os.Getenv("PQC_WEB_STATIC_TEST_DIR"))
	if root == "" {
		t.Skip("set PQC_WEB_STATIC_TEST_DIR to the built dashboard")
	}
	handler, err := LoadStatic(StaticConfig{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if len(handler.assets) < 2 || !strings.Contains(string(handler.index.body), "type=\"module\"") {
		t.Fatalf("built dashboard assets=%d index is not the reviewed Vite entry", len(handler.assets))
	}
	for path, asset := range handler.assets {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Body.Len() != len(asset.body) || !strings.Contains(response.Header().Get("Cache-Control"), "immutable") {
			t.Fatalf("asset=%s status=%d bytes=%d cache=%q", path, response.Code, response.Body.Len(), response.Header().Get("Cache-Control"))
		}
	}
}

func staticFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.html": "dashboard-index", "assets/app-abc.js": "javascript-body", "assets/app-abc.css": "css-body"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}
