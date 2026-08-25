package workerbrokerdeploy

import (
	"os"
	"strings"
	"testing"
)

func TestWorkerCredentialBrokerDockerfileIsMinimalAndRoleSpecific(t *testing.T) {
	body, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	content := string(body)
	for _, required := range []string{
		"cmd/pqcscan-credential-broker", "CGO_ENABLED=0", "-buildvcs=false", "-trimpath",
		"USER 65532:65532", "ENTRYPOINT [\"/usr/local/bin/pqcscan-credential-broker\"]",
	} {
		if !strings.Contains(content, required) {
			t.Errorf("worker credential-broker Dockerfile missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"COPY . .", "pqcscan-worker ./", "pqcscan-collector-broker", "pqcscan-controller", "pqcscan-collector ./",
		":latest", "USER root", "COPY config", "COPY .env", "EXPOSE ",
	} {
		if strings.Contains(content, forbidden) {
			t.Errorf("worker credential-broker Dockerfile contains forbidden %q", forbidden)
		}
	}
}
