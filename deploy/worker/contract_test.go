package workerdeploy

import (
	"os"
	"strings"
	"testing"
)

func TestEvaluationContainerKeepsReviewedHardeningControls(t *testing.T) {
	compose := readDeploymentFile(t, "compose.yaml")
	for _, required := range []string{
		"read_only: true", "cap_drop:", "- ALL", "no-new-privileges:true", "pids_limit: 128",
		"mem_limit: 2g", "cpus: 2.0", "noexec,nosuid,nodev", "127.0.0.1:${PQC_WORKER_HEALTH_PORT",
	} {
		if !strings.Contains(compose, required) {
			t.Errorf("worker Compose profile is missing %q", required)
		}
	}
	for _, forbidden := range []string{"privileged: true", "network_mode: host", "/var/run/docker.sock", "cap_add:"} {
		if strings.Contains(compose, forbidden) {
			t.Errorf("worker Compose profile permits forbidden control %q", forbidden)
		}
	}

	dockerfile := readDeploymentFile(t, "Dockerfile")
	for _, required := range []string{"CGO_ENABLED=0", "USER 65532:65532", "HEALTHCHECK", "pqcscan-worker", "golang:1.25-bookworm@sha256:", "alpine:3.22@sha256:"} {
		if !strings.Contains(dockerfile, required) {
			t.Errorf("worker image is missing %q", required)
		}
	}
	if strings.Contains(dockerfile, "COPY .env") || strings.Contains(dockerfile, "COPY config/worker.container.example.json /etc") {
		t.Fatal("worker image embeds environment or runtime authority")
	}
}

func readDeploymentFile(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
