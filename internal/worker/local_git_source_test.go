package worker

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/execution"
)

func TestLocalGitSourceMaterializesExactAllowlistedCommit(t *testing.T) {
	repository, commit, gitBinary := localGitFixture(t, false)
	source, err := NewLocalGitSource(gitBinary, []LocalGitRepository{{IntegrationID: "local-001", RepositoryID: "example/payments", Path: repository}})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "destination")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	repositoryID, gotCommit, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{
		IntegrationID: "local-001", RepositoryID: "example/payments", Ref: "refs/heads/main", CommitSHA: commit,
	}), destination)
	if err != nil {
		t.Fatal(err)
	}
	if repositoryID != "example/payments" || gotCommit != commit {
		t.Fatalf("identity=%s@%s", repositoryID, gotCommit)
	}
	body, err := os.ReadFile(filepath.Join(destination, "main.go"))
	if err != nil || string(body) != "package main\n" {
		t.Fatalf("materialized body=%q error=%v", body, err)
	}
	info, err := os.Stat(filepath.Join(destination, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("materialized mode=%v", info.Mode())
	}
	if _, err := os.Stat(filepath.Join(destination, ".git")); !os.IsNotExist(err) {
		t.Fatal("Git metadata entered the scan workspace")
	}
}

func TestLocalGitSourceRejectsUnknownTargetsAndUnsafeEntries(t *testing.T) {
	repository, commit, gitBinary := localGitFixture(t, false)
	source, err := NewLocalGitSource(gitBinary, []LocalGitRepository{{IntegrationID: "local-001", RepositoryID: "example/payments", Path: repository}})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "destination")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "local-001", RepositoryID: "example/other", CommitSHA: commit}), destination); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("unknown repository error=%v", err)
	}
	if _, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "local-001", RepositoryID: "example/payments", CommitSHA: strings.Repeat("f", 40)}), destination); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("unknown commit error=%v", err)
	}

	if runtime.GOOS == "windows" {
		return
	}
	linkedRepository, linkedCommit, _ := localGitFixture(t, true)
	linkedSource, err := NewLocalGitSource(gitBinary, []LocalGitRepository{{IntegrationID: "local-002", RepositoryID: "example/linked", Path: linkedRepository}})
	if err != nil {
		t.Fatal(err)
	}
	linkedDestination := filepath.Join(t.TempDir(), "destination")
	if err := os.Mkdir(linkedDestination, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := linkedSource.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "local-002", RepositoryID: "example/linked", CommitSHA: linkedCommit}), linkedDestination); err == nil || !strings.Contains(err.Error(), "links") {
		t.Fatalf("symlink archive entry error=%v", err)
	}
}

func TestLocalGitSourceDoesNotHonorRepositoryExportIgnore(t *testing.T) {
	repository, _, gitBinary := localGitFixture(t, false)
	if err := os.WriteFile(filepath.Join(repository, ".gitattributes"), []byte("hidden.go export-ignore\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repository, "hidden.go"), []byte("package hidden\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, gitBinary, repository, "add", "--all")
	runGit(t, gitBinary, repository, "-c", "user.name=PQCScan Test", "-c", "user.email=test@example.com", "commit", "--quiet", "-m", "export-ignore fixture")
	commit := strings.TrimSpace(runGit(t, gitBinary, repository, "rev-parse", "HEAD"))
	source, err := NewLocalGitSource(gitBinary, []LocalGitRepository{{IntegrationID: "local-001", RepositoryID: "example/payments", Path: repository}})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "destination")
	if err := os.Mkdir(destination, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := source.Materialize(t.Context(), acquisitionRequest(execution.RepositoryTarget{IntegrationID: "local-001", RepositoryID: "example/payments", CommitSHA: commit}), destination); err != nil {
		t.Fatal(err)
	}
	if body, err := os.ReadFile(filepath.Join(destination, "hidden.go")); err != nil || string(body) != "package hidden\n" {
		t.Fatalf("export-ignored committed file was not materialized: body=%q error=%v", body, err)
	}
}

func TestLocalGitSourceConfigurationFailsClosed(t *testing.T) {
	if _, err := NewLocalGitSource("missing-pqcscan-git", []LocalGitRepository{{IntegrationID: "local-001", RepositoryID: "example/payments", Path: t.TempDir()}}); err == nil {
		t.Fatal("missing Git executable accepted")
	}
	gitBinary, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	if _, err := NewLocalGitSource(gitBinary, nil); err == nil {
		t.Fatal("empty repository allowlist accepted")
	}
	if _, err := safeTreeName("../../escape"); err == nil {
		t.Fatal("tree traversal accepted")
	}
	if _, err := safeTreeName(`folder\escape`); err == nil {
		t.Fatal("ambiguous tree separator accepted")
	}
}

func TestReadGitTreeBoundsMetadataMemory(t *testing.T) {
	record := []byte("100644 blob " + strings.Repeat("a", 40) + "\tmain.go\x00")
	if _, err := readGitTree(t.Context(), bytes.NewReader(record), 1, len(record)-2); err == nil || !strings.Contains(err.Error(), "metadata limit") {
		t.Fatalf("tree metadata limit error=%v", err)
	}
}

func localGitFixture(t *testing.T, includeSymlink bool) (string, string, string) {
	t.Helper()
	gitBinary, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	repository := t.TempDir()
	runGit(t, gitBinary, repository, "init", "--quiet")
	if err := os.WriteFile(filepath.Join(repository, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if includeSymlink {
		if err := os.Symlink("main.go", filepath.Join(repository, "linked.go")); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, gitBinary, repository, "add", "--all")
	runGit(t, gitBinary, repository, "-c", "user.name=PQCScan Test", "-c", "user.email=test@example.com", "commit", "--quiet", "-m", "fixture")
	commit := strings.TrimSpace(runGit(t, gitBinary, repository, "rev-parse", "HEAD"))
	return repository, commit, gitBinary
}

func runGit(t *testing.T, gitBinary, directory string, arguments ...string) string {
	t.Helper()
	command := exec.CommandContext(context.Background(), gitBinary, append([]string{"-C", directory}, arguments...)...)
	command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0")
	output, err := command.Output()
	if err != nil {
		t.Fatalf("git %v: %v", arguments, err)
	}
	return string(output)
}
