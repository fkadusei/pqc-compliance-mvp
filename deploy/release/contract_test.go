package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWorkerImageReleaseWorkflowKeepsSupplyChainControls(t *testing.T) {
	workflow := readReleaseFile(t, "../../.github/workflows/release-worker-image.yml")
	for _, required := range []string{
		"tags:\n      - \"v*.*.*\"",
		"permissions: {}",
		"environment: worker-image-release",
		"contents: read",
		"packages: write",
		"id-token: write",
		"persist-credentials: false",
		"compare/${GITHUB_SHA}...main",
		"release commit must already be contained in main",
		"Verify source version matches immutable tag",
		`"v${source_version}" != "${GITHUB_REF_NAME}"`,
		"release tag does not match the source version",
		"platforms: linux/amd64,linux/arm64",
		"push: true",
		"sbom: true",
		"provenance: mode=max",
		"flavor: latest=false",
		"type=semver,pattern={{version}}",
		"type=sha,format=long",
		"cosign sign --yes",
		"--new-bundle-format=true",
		"cosign verify",
		"https://token.actions.githubusercontent.com",
		".github/workflows/release-worker-image.yml@${GITHUB_REF}",
		"org.opencontainers.image.source=${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}",
		"org.opencontainers.image.revision=${GITHUB_SHA}",
		"pqcscan.release.ref=${GITHUB_REF}",
		"${IMAGE}@${DIGEST}",
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("release workflow is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"pull_request:",
		"workflow_dispatch:",
		"contents: write",
		"attestations: write",
		"@main",
		"@master",
		"@latest",
		"image: latest",
		"type=raw,value=latest",
		"COSIGN_PASSWORD",
		"COSIGN_PRIVATE_KEY",
		"--key ",
		"--new-bundle-format=false",
		"--registry-referrers-mode=legacy",
		"--insecure-ignore",
		"--check-claims=false",
		"continue-on-error: true",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("release workflow contains forbidden control %q", forbidden)
		}
	}
	if got := strings.Count(workflow, "secrets."); got != 1 || !strings.Contains(workflow, "secrets.GITHUB_TOKEN") {
		t.Fatalf("release workflow may use only the ephemeral GitHub token, got %d secret references", got)
	}

	actionLine := regexp.MustCompile(`(?m)^\s*uses:\s+[^\s]+@[0-9a-f]{40}\s+#\s+v[0-9]+\.[0-9]+\.[0-9]+$`)
	usesLine := regexp.MustCompile(`(?m)^\s*uses:`)
	if got, want := len(actionLine.FindAllString(workflow, -1)), len(usesLine.FindAllString(workflow, -1)); got != want {
		t.Fatalf("every third-party action must be pinned to a full commit with a version comment: pinned=%d total=%d", got, want)
	}
}

func TestWorkerCredentialBrokerReleaseWorkflowKeepsRoleAndSupplyChainControls(t *testing.T) {
	workflow := readReleaseFile(t, "../../.github/workflows/release-worker-broker-image.yml")
	for _, required := range []string{
		"tags:\n      - \"v*.*.*\"", "permissions: {}", "environment: worker-image-release",
		"contents: read", "packages: write", "id-token: write", "persist-credentials: false",
		"compare/${GITHUB_SHA}...main", `"v${source_version}" != "${GITHUB_REF_NAME}"`,
		"IMAGE: ghcr.io/fkadusei/pqcscan-credential-broker", "ROLE: credential-broker",
		"file: deploy/worker-broker/Dockerfile", "platforms: linux/amd64,linux/arm64",
		"push: true", "sbom: true", "provenance: mode=max", "flavor: latest=false",
		"cosign sign --yes", "--new-bundle-format=true", "cosign verify",
		".github/workflows/release-worker-broker-image.yml@${GITHUB_REF}",
		"pqcscan.workload.role=${ROLE}", `"${IMAGE}@${DIGEST}"`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("worker credential-broker release workflow is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"pull_request:", "workflow_dispatch:", "contents: write", "@main", "@master", "@latest",
		"type=raw,value=latest", "COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD", "--key ",
		"--insecure-ignore", "--check-claims=false", "continue-on-error: true",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("worker credential-broker release workflow contains forbidden control %q", forbidden)
		}
	}
	if got := strings.Count(workflow, "secrets."); got != 1 || !strings.Contains(workflow, "secrets.GITHUB_TOKEN") {
		t.Fatalf("worker credential-broker release workflow may use only the ephemeral GitHub token, got %d secret references", got)
	}
	actionLine := regexp.MustCompile(`(?m)^\s*uses:\s+[^\s]+@[0-9a-f]{40}\s+#\s+v[0-9]+\.[0-9]+\.[0-9]+$`)
	usesLine := regexp.MustCompile(`(?m)^\s*uses:`)
	if got, want := len(actionLine.FindAllString(workflow, -1)), len(usesLine.FindAllString(workflow, -1)); got != want {
		t.Fatalf("every worker credential-broker release action must be pinned: pinned=%d total=%d", got, want)
	}
}

func TestDiscoveryImageReleaseWorkflowKeepsRoleAndSupplyChainControls(t *testing.T) {
	workflow := readReleaseFile(t, "../../.github/workflows/release-discovery-images.yml")
	for _, required := range []string{
		"tags:\n      - \"v*.*.*\"", "permissions: {}", "environment: discovery-image-release",
		"contents: read", "packages: write", "id-token: write", "persist-credentials: false",
		"compare/${GITHUB_SHA}...main", `"v${source_version}" != "${GITHUB_REF_NAME}"`,
		"role: controller", "image: ghcr.io/fkadusei/pqcscan-controller", "dockerfile: deploy/controller/Dockerfile",
		"role: collector", "image: ghcr.io/fkadusei/pqcscan-collector", "dockerfile: deploy/collector/Dockerfile",
		"role: collector-broker", "image: ghcr.io/fkadusei/pqcscan-collector-broker", "dockerfile: deploy/broker/Dockerfile",
		"platforms: linux/amd64,linux/arm64", "push: true", "sbom: true", "provenance: mode=max",
		"flavor: latest=false", "cosign sign --yes", "--new-bundle-format=true", "cosign verify",
		".github/workflows/release-discovery-images.yml@${GITHUB_REF}",
		"pqcscan.workload.role=${ROLE}", `"${IMAGE}@${DIGEST}"`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("discovery release workflow is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"pull_request:", "workflow_dispatch:", "contents: write", "@main", "@master", "@latest",
		"type=raw,value=latest", "COSIGN_PRIVATE_KEY", "COSIGN_PASSWORD", "--key ",
		"--insecure-ignore", "--check-claims=false", "continue-on-error: true",
	} {
		if strings.Contains(workflow, forbidden) {
			t.Errorf("discovery release workflow contains forbidden control %q", forbidden)
		}
	}
	if got := strings.Count(workflow, "secrets."); got != 1 || !strings.Contains(workflow, "secrets.GITHUB_TOKEN") {
		t.Fatalf("discovery release workflow may use only the ephemeral GitHub token, got %d secret references", got)
	}
	actionLine := regexp.MustCompile(`(?m)^\s*uses:\s+[^\s]+@[0-9a-f]{40}\s+#\s+v[0-9]+\.[0-9]+\.[0-9]+$`)
	usesLine := regexp.MustCompile(`(?m)^\s*uses:`)
	if got, want := len(actionLine.FindAllString(workflow, -1)), len(usesLine.FindAllString(workflow, -1)); got != want {
		t.Fatalf("every discovery release action must be pinned: pinned=%d total=%d", got, want)
	}
}

func TestDiscoveryImageBuildContextAndDockerfilesStayRoleSpecific(t *testing.T) {
	ignore := readReleaseFile(t, "../../.dockerignore")
	for _, required := range []string{"!cmd/pqcscan-controller/**", "!cmd/pqcscan-collector/**", "!cmd/pqcscan-collector-broker/**", "!internal/**"} {
		if !strings.Contains(ignore, required) {
			t.Errorf("docker ignore policy is missing %q", required)
		}
	}
	roles := map[string]string{"controller": "pqcscan-controller", "collector": "pqcscan-collector", "broker": "pqcscan-collector-broker"}
	for role, binary := range roles {
		dockerfile := readReleaseFile(t, "../"+role+"/Dockerfile")
		for _, required := range []string{"COPY cmd/" + binary, "CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH", "USER 65532:65532"} {
			if !strings.Contains(dockerfile, required) {
				t.Errorf("%s Dockerfile is missing %q", role, required)
			}
		}
		for otherRole, otherBinary := range roles {
			if otherRole != role && strings.Contains(dockerfile, "COPY cmd/"+otherBinary+" ") {
				t.Errorf("%s Dockerfile includes role-confused %s input", role, otherRole)
			}
		}
		if strings.Contains(dockerfile, "COPY . .") {
			t.Errorf("%s Dockerfile includes broad input", role)
		}
	}
}

func TestDiscoveryVerificationRejectsMutableOrUnapprovedImage(t *testing.T) {
	for _, image := range []string{"ghcr.io/fkadusei/pqcscan-controller:latest", "ghcr.io/fkadusei/pqcscan-worker@sha256:" + strings.Repeat("a", 64)} {
		cmd := exec.Command("bash", "verify-discovery-image.sh")
		cmd.Env = append(os.Environ(), "IMAGE_REF="+image, "RELEASE_TAG=v1.2.3", "RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567")
		if err := cmd.Run(); err == nil {
			t.Fatalf("verification accepted %s", image)
		}
	}
}

func TestDiscoveryVerificationBindsRepositoryRoleAndWorkflow(t *testing.T) {
	temp := t.TempDir()
	argsFile := filepath.Join(temp, "args")
	fake := filepath.Join(temp, "cosign")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARGS_FILE\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"controller", "collector", "collector-broker"} {
		cmd := exec.Command("bash", "verify-discovery-image.sh")
		cmd.Env = append(os.Environ(), "PATH="+temp+":"+os.Getenv("PATH"), "ARGS_FILE="+argsFile,
			"IMAGE_REF=ghcr.io/fkadusei/pqcscan-"+role+"@sha256:"+strings.Repeat("a", 64),
			"RELEASE_TAG=v1.2.3", "RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s verifier failed: %v: %s", role, err, output)
		}
		args, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatal(err)
		}
		joined := string(args)
		for _, required := range []string{"release-discovery-images.yml@refs/tags/v1.2.3", "pqcscan.workload.role=" + role, "pqcscan-" + role + "@sha256:"} {
			if !strings.Contains(joined, required) {
				t.Errorf("%s verifier missing %q", role, required)
			}
		}
	}
}

func TestWorkerImageBuildContextExcludesUnneededAndSensitiveFiles(t *testing.T) {
	ignore := readReleaseFile(t, "../../.dockerignore")
	for _, required := range []string{
		"**",
		"!go.mod",
		"!go.sum",
		"!cmd/pqcscan-worker/**",
		"!cmd/pqcscan-credential-broker/**",
		"!internal/**",
	} {
		if !strings.Contains(ignore, required) {
			t.Errorf("docker ignore policy is missing %q", required)
		}
	}
	for _, forbidden := range []string{"!.git", "!.env", "!config/", "!docs/", "!testdata/"} {
		if strings.Contains(ignore, forbidden) {
			t.Errorf("docker ignore policy re-includes forbidden build context %q", forbidden)
		}
	}

	dockerfile := readReleaseFile(t, "../worker/Dockerfile")
	for _, required := range []string{
		"FROM --platform=$BUILDPLATFORM golang:1.25-bookworm@sha256:",
		"ARG TARGETOS TARGETARCH",
		"COPY cmd/pqcscan-worker ./cmd/pqcscan-worker",
		"COPY internal ./internal",
		"CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH",
		"-buildvcs=false",
		"FROM alpine:3.22@sha256:",
		"USER 65532:65532",
	} {
		if !strings.Contains(dockerfile, required) {
			t.Errorf("worker Dockerfile is missing %q", required)
		}
	}
	for _, forbidden := range []string{"COPY . .", "ADD ", "COPY .env", "COPY config", "COPY docs", "COPY testdata"} {
		if strings.Contains(dockerfile, forbidden) {
			t.Errorf("worker Dockerfile contains forbidden build input %q", forbidden)
		}
	}
}

func TestWorkerCredentialBrokerImageBuildContextAndDockerfileStayRoleSpecific(t *testing.T) {
	dockerfile := readReleaseFile(t, "../worker-broker/Dockerfile")
	for _, required := range []string{
		"FROM --platform=$BUILDPLATFORM golang:1.25-bookworm@sha256:",
		"COPY cmd/pqcscan-credential-broker ./cmd/pqcscan-credential-broker",
		"COPY internal ./internal", "CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH",
		"-buildvcs=false", "-trimpath", "FROM alpine:3.22@sha256:",
		"USER 65532:65532", "ENTRYPOINT [\"/usr/local/bin/pqcscan-credential-broker\"]",
	} {
		if !strings.Contains(dockerfile, required) {
			t.Errorf("worker credential-broker Dockerfile is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"COPY . .", "COPY cmd/pqcscan-worker ", "COPY cmd/pqcscan-collector ",
		"COPY cmd/pqcscan-collector-broker ", "COPY config", "COPY .env", "EXPOSE ",
	} {
		if strings.Contains(dockerfile, forbidden) {
			t.Errorf("worker credential-broker Dockerfile contains forbidden input %q", forbidden)
		}
	}
}

func TestVerificationScriptPinsDigestAndWorkflowIdentity(t *testing.T) {
	script := readReleaseFile(t, "verify-worker-image.sh")
	for _, required := range []string{
		"IMAGE_REF",
		"RELEASE_TAG",
		"RELEASE_COMMIT",
		"@sha256:",
		"cosign verify",
		"--certificate-identity",
		"--certificate-oidc-issuer",
		"https://token.actions.githubusercontent.com",
		".github/workflows/release-worker-image.yml@refs/tags/${RELEASE_TAG}",
		"org.opencontainers.image.revision=${RELEASE_COMMIT}",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("verification script is missing %q", required)
		}
	}
	for _, forbidden := range []string{"--insecure-ignore", "--check-claims=false", "--key ", ":latest"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("verification script contains forbidden control %q", forbidden)
		}
	}
}

func TestVerificationScriptRejectsMutableImageReference(t *testing.T) {
	cmd := exec.Command("bash", "verify-worker-image.sh")
	cmd.Env = append(os.Environ(),
		"IMAGE_REF=ghcr.io/fkadusei/pqcscan-worker:latest",
		"RELEASE_TAG=v1.2.3",
		"RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567",
	)
	if err := cmd.Run(); err == nil {
		t.Fatal("verification script accepted a mutable image tag")
	}
}

func TestVerificationScriptInvokesCosignWithClosedIdentityAndClaims(t *testing.T) {
	temp := t.TempDir()
	argsFile := filepath.Join(temp, "args")
	fake := filepath.Join(temp, "cosign")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARGS_FILE\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	digest := strings.Repeat("a", 64)
	commit := "0123456789abcdef0123456789abcdef01234567"
	cmd := exec.Command("bash", "verify-worker-image.sh")
	cmd.Env = append(os.Environ(),
		"PATH="+temp+":"+os.Getenv("PATH"),
		"ARGS_FILE="+argsFile,
		"IMAGE_REF=ghcr.io/fkadusei/pqcscan-worker@sha256:"+digest,
		"RELEASE_TAG=v1.2.3",
		"RELEASE_COMMIT="+commit,
	)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("verification script failed: %v: %s", err, output)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	joined := string(args)
	for _, required := range []string{
		"verify\n",
		"--certificate-identity\nhttps://github.com/fkadusei/pqc-compliance-mvp/.github/workflows/release-worker-image.yml@refs/tags/v1.2.3\n",
		"--certificate-oidc-issuer\nhttps://token.actions.githubusercontent.com\n",
		"org.opencontainers.image.revision=" + commit,
		"pqcscan.release.ref=refs/tags/v1.2.3",
		"ghcr.io/fkadusei/pqcscan-worker@sha256:" + digest,
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("cosign invocation is missing %q; args: %s", required, joined)
		}
	}
}

func TestWorkerCredentialBrokerVerifierRejectsMutableOrWrongRepository(t *testing.T) {
	for _, image := range []string{
		"ghcr.io/fkadusei/pqcscan-credential-broker:latest",
		"ghcr.io/fkadusei/pqcscan-collector-broker@sha256:" + strings.Repeat("a", 64),
		"ghcr.io/fkadusei/pqcscan-worker@sha256:" + strings.Repeat("a", 64),
	} {
		cmd := exec.Command("bash", "verify-worker-broker-image.sh")
		cmd.Env = append(os.Environ(), "IMAGE_REF="+image, "RELEASE_TAG=v1.2.3",
			"RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567")
		if err := cmd.Run(); err == nil {
			t.Fatalf("worker credential-broker verifier accepted %s", image)
		}
	}
}

func TestWorkerCredentialBrokerVerifierBindsWorkflowRoleAndClaims(t *testing.T) {
	temp := t.TempDir()
	argsFile := filepath.Join(temp, "args")
	fake := filepath.Join(temp, "cosign")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ARGS_FILE\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "verify-worker-broker-image.sh")
	cmd.Env = append(os.Environ(), "PATH="+temp+":"+os.Getenv("PATH"), "ARGS_FILE="+argsFile,
		"IMAGE_REF=ghcr.io/fkadusei/pqcscan-credential-broker@sha256:"+strings.Repeat("a", 64),
		"RELEASE_TAG=v1.2.3", "RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("worker credential-broker verifier failed: %v: %s", err, output)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	joined := string(args)
	for _, required := range []string{
		"release-worker-broker-image.yml@refs/tags/v1.2.3", "pqcscan.workload.role=credential-broker",
		"org.opencontainers.image.revision=0123456789abcdef0123456789abcdef01234567",
		"pqcscan-credential-broker@sha256:" + strings.Repeat("a", 64),
	} {
		if !strings.Contains(joined, required) {
			t.Errorf("worker credential-broker verifier missing %q", required)
		}
	}
}

func readReleaseFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
