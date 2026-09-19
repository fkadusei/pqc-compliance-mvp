package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestMatchedWebReleaseWorkflowKeepsSupplyChainAndVersionControls(t *testing.T) {
	workflow := readReleaseFile(t, "../../.github/workflows/release-web-image.yml")
	for _, required := range []string{
		"tags:\n      - \"v*.*.*\"", "permissions: {}", "environment: web-image-release",
		"contents: read", "packages: write", "id-token: write", "persist-credentials: false",
		"compare/${GITHUB_SHA}...main", "source_version", "frontend_version", "deploy/web/Dockerfile",
		"platforms: linux/amd64,linux/arm64", "push: true", "sbom: true", "provenance: mode=max",
		"flavor: latest=false", "cosign sign --yes", "--new-bundle-format=true", "cosign verify",
		".github/workflows/release-web-image.yml@${GITHUB_REF}", "pqcscan.workload.role=${ROLE}",
		"pqcscan.web.bundle=matched-v1", `"${IMAGE}@${DIGEST}"`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("matched web release workflow missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"pull_request:", "workflow_dispatch:", "contents: write", "@main", "@master", "@latest",
		"type=raw,value=latest", "COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD", "--key ",
		"--insecure-ignore", "--check-claims=false", "continue-on-error: true",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("matched web release workflow contains forbidden control %q", forbidden)
		}
	}
	if got := strings.Count(workflow, "secrets."); got != 1 || !strings.Contains(workflow, "secrets.GITHUB_TOKEN") {
		t.Fatalf("matched web workflow may use only the ephemeral GitHub token, got %d secret references", got)
	}
	actionLine := regexp.MustCompile(`(?m)^\s*uses:\s+[^\s]+@[0-9a-f]{40}\s+#\s+v[0-9]+\.[0-9]+\.[0-9]+$`)
	usesLine := regexp.MustCompile(`(?m)^\s*uses:`)
	if got, want := len(actionLine.FindAllString(workflow, -1)), len(usesLine.FindAllString(workflow, -1)); got != want {
		t.Fatalf("every matched web release action must be pinned: pinned=%d total=%d", got, want)
	}
}

func TestMatchedWebVerifierRejectsMutableOrRoleConfusedImage(t *testing.T) {
	for _, image := range []string{
		"ghcr.io/fkadusei/pqcscan-web:latest",
		"ghcr.io/fkadusei/pqcscan-worker@sha256:" + strings.Repeat("a", 64),
		"ghcr.io/fkadusei/pqcscan-web@sha256:" + strings.Repeat("z", 64),
	} {
		command := exec.Command("sh", "verify-web-image.sh")
		command.Env = append(os.Environ(), "IMAGE_REF="+image, "RELEASE_TAG=v1.2.3",
			"RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567")
		if err := command.Run(); err == nil {
			t.Fatalf("web verifier accepted %s", image)
		}
	}
}

func TestMatchedWebVerifierRejectsAmbiguousTagAndCommit(t *testing.T) {
	for _, values := range []struct{ tag, commit string }{
		{"v1x.2.3", "0123456789abcdef0123456789abcdef01234567"},
		{"v1.2.3", "0123456789ABCDEF0123456789ABCDEF01234567"},
	} {
		command := exec.Command("sh", "verify-web-image.sh")
		command.Env = append(os.Environ(), "IMAGE_REF=ghcr.io/fkadusei/pqcscan-web@sha256:"+strings.Repeat("a", 64),
			"RELEASE_TAG="+values.tag, "RELEASE_COMMIT="+values.commit)
		if err := command.Run(); err == nil {
			t.Fatalf("web verifier accepted tag=%q commit=%q", values.tag, values.commit)
		}
	}
}

func TestMatchedWebVerifierBindsWorkflowRoleAndBundle(t *testing.T) {
	temporary := t.TempDir()
	arguments := filepath.Join(temporary, "args")
	fake := filepath.Join(temporary, "cosign")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARGS_FILE\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("sh", "verify-web-image.sh")
	command.Env = append(os.Environ(), "PATH="+temporary+":"+os.Getenv("PATH"), "ARGS_FILE="+arguments,
		"IMAGE_REF=ghcr.io/fkadusei/pqcscan-web@sha256:"+strings.Repeat("a", 64), "RELEASE_TAG=v1.2.3",
		"RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("web verifier failed: %v: %s", err, output)
	}
	body, err := os.ReadFile(arguments)
	if err != nil {
		t.Fatal(err)
	}
	joined := string(body)
	for _, required := range []string{
		"release-web-image.yml@refs/tags/v1.2.3", "pqcscan.workload.role=web",
		"pqcscan.web.bundle=matched-v1", "pqcscan-web@sha256:",
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("web verifier missing %q", required)
		}
	}
}
