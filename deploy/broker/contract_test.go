package brokerdeploy

import (
	"os"
	"strings"
	"testing"
)

func TestBrokerDockerfileIsMinimalAndRoleSpecific(t *testing.T) {
	body, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	content := string(body)
	for _, required := range []string{
		"cmd/pqcscan-collector-broker", "CGO_ENABLED=0", "USER 65532:65532",
		"ENTRYPOINT [\"/usr/local/bin/pqcscan-collector-broker\"]", "EXPOSE 8444",
	} {
		if !strings.Contains(content, required) {
			t.Errorf("broker Dockerfile missing %q", required)
		}
	}
	for _, forbidden := range []string{"COPY . .", "pqcscan-controller", "pqcscan-collector ./", ":latest", "USER root"} {
		if strings.Contains(content, forbidden) {
			t.Errorf("broker Dockerfile contains forbidden %q", forbidden)
		}
	}
}
