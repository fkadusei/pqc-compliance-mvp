package controllerdeploy

import (
	"os"
	"strings"
	"testing"
)

func TestControllerImageIsMinimalAndNonRoot(t *testing.T) {
	body, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, required := range []string{"CGO_ENABLED=0", "pqcscan-controller", "USER 65532:65532", "golang:1.25-bookworm@sha256:", "alpine:3.22@sha256:"} {
		if !strings.Contains(text, required) {
			t.Errorf("controller Dockerfile missing %q", required)
		}
	}
	for _, forbidden := range []string{"COPY . .", "COPY .env", "pqcscan-collector", "pqcscan-worker", "latest"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("controller Dockerfile contains forbidden %q", forbidden)
		}
	}
}
