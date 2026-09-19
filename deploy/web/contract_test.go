package webdeploy

import (
	"os"
	"strings"
	"testing"
)

func TestMatchedWebImageIsMinimalNonRootAndVersionBound(t *testing.T) {
	body, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, required := range []string{
		"node:24.19.0-bookworm-slim@sha256:", "golang:1.26.6-bookworm@sha256:", "alpine:3.22@sha256:",
		"npm ci --ignore-scripts --no-audit --no-fund", "npm run build", "CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH",
		"COPY --from=frontend --chown=65532:65532 /src/web/dist/dashboard /opt/pqcscan/web",
		"backend_version=\"$(/usr/local/bin/pqcscan-web version)\"", "test \"$backend_version\" = \"$frontend_version\"",
		"matched-web.json", "USER 65532:65532", "ENTRYPOINT [\"/usr/local/bin/pqcscan-web\"]", "CMD [\"version\"]",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("web Dockerfile missing %q", required)
		}
	}
	for _, forbidden := range []string{"COPY . .", "COPY .env", "npm run dev", "latest", "USER root"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("web Dockerfile contains forbidden %q", forbidden)
		}
	}
}

func TestWebBuildContextExcludesLocalAndGeneratedState(t *testing.T) {
	body, err := os.ReadFile("../../.dockerignore")
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, required := range []string{
		"!cmd/pqcscan-web/**", "!internal/**", "!web/package-lock.json", "!web/apps/**", "!web/packages/**",
		"web/node_modules", "web/dist", "web/storybook-static", "web/test-results",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("web build context policy missing %q", required)
		}
	}
	for _, forbidden := range []string{"!.env", "!.git", "!configs/**", "!pqcscan-output/**"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("web build context re-includes sensitive path %q", forbidden)
		}
	}
}
