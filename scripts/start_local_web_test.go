package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLocalWebLauncherSyntaxAndSecretBoundary(t *testing.T) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve launcher test path")
	}
	path := filepath.Join(filepath.Dir(current), "start-local-web.sh")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, required := range []string{
		"set -Eeuo pipefail", "umask 077", ".local/manual-web", "PQC_LOCAL_WEB_API_PORT:-18080",
		"require_private_file", "owned_process_running", "did not stop; no forced kill was used",
		"PQC_POSTGRES_ADMIN_DSN", "PQC_WEB_CONTROL_PLANE_BEARER", "local_password_evaluation_v1",
		"activation", "clear-activation", "platform-activation", "clear-platform-activation",
		"provision-local-platform-operator", `"roles":["platform-operator"]`, "pbcopy <", "chmod 600", "--cacert",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("launcher is missing %q", required)
		}
	}
	for _, forbidden := range []string{"set -x", "rm -rf", "kill -KILL", "cat \"$ACTIVATION_FILE\"",
		"cat \"$PLATFORM_ACTIVATION_FILE\"", "echo $CONTROL_PLANE_TOKEN", "docker compose down"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("launcher contains prohibited construct %q", forbidden)
		}
	}
	command := exec.Command("bash", "-n", path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("launcher syntax: %v: %s", err, output)
	}
	command = exec.Command(path, "--help")
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "start|stop|status|activation|clear-activation") {
		t.Fatalf("launcher help: %v: %s", err, output)
	}
}
