package worker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/execution"
)

var (
	integrationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	repositoryIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$`)
)

const hardMaxGitTreeMetadataBytes = 64 << 20

type LocalGitRepository struct {
	IntegrationID string `json:"integration_id"`
	RepositoryID  string `json:"repository_id"`
	Path          string `json:"path"`
}

// LocalGitSource materializes an immutable commit from an explicitly
// configured local Git mirror or repository. It never accepts a repository
// path or URL from a job and performs no network operation. This adapter is
// useful for development, air-gapped mirrors, and provider-adapter testing;
// hosted GitHub/GitLab/Bitbucket credentials remain separate future adapters.
type LocalGitSource struct {
	gitBinary    string
	repositories map[string]string
	resources    ResourcePolicy
}

func NewLocalGitSource(gitBinary string, repositories []LocalGitRepository) (*LocalGitSource, error) {
	return NewLocalGitSourceWithPolicy(gitBinary, repositories, DefaultResourcePolicy())
}

func NewLocalGitSourceWithPolicy(gitBinary string, repositories []LocalGitRepository, resources ResourcePolicy) (*LocalGitSource, error) {
	if err := resources.validate(); err != nil {
		return nil, err
	}
	resolvedGit, err := exec.LookPath(strings.TrimSpace(gitBinary))
	if err != nil {
		return nil, errors.New("worker local Git source: configured Git executable was not found")
	}
	resolvedGit, err = filepath.EvalSymlinks(resolvedGit)
	if err != nil {
		return nil, errors.New("worker local Git source: resolve Git executable")
	}
	resolvedGit, err = filepath.Abs(resolvedGit)
	if err != nil {
		return nil, errors.New("worker local Git source: resolve Git executable path")
	}
	gitInfo, err := os.Stat(resolvedGit)
	if err != nil || !gitInfo.Mode().IsRegular() || gitInfo.Mode().Perm()&0o111 == 0 {
		return nil, errors.New("worker local Git source: Git executable must be an executable regular file")
	}
	if len(repositories) == 0 || len(repositories) > 1000 {
		return nil, errors.New("worker local Git source: configure between 1 and 1000 repositories")
	}
	configured := make(map[string]string, len(repositories))
	for _, repository := range repositories {
		if !integrationIDPattern.MatchString(repository.IntegrationID) || !repositoryIDPattern.MatchString(repository.RepositoryID) {
			return nil, errors.New("worker local Git source: invalid integration or repository ID")
		}
		absolute, err := filepath.Abs(strings.TrimSpace(repository.Path))
		if err != nil {
			return nil, errors.New("worker local Git source: resolve repository path")
		}
		info, err := os.Lstat(absolute)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("worker local Git source: repository must be an existing non-symlink directory")
		}
		canonical, err := filepath.EvalSymlinks(absolute)
		if err != nil {
			return nil, errors.New("worker local Git source: resolve canonical repository path")
		}
		canonicalInfo, err := os.Stat(canonical)
		if err != nil || !canonicalInfo.IsDir() {
			return nil, errors.New("worker local Git source: canonical repository must be an existing directory")
		}
		key := localGitKey(repository.IntegrationID, repository.RepositoryID)
		if _, duplicate := configured[key]; duplicate {
			return nil, errors.New("worker local Git source: duplicate integration/repository mapping")
		}
		configured[key] = filepath.Clean(canonical)
	}
	return &LocalGitSource{gitBinary: filepath.Clean(resolvedGit), repositories: configured, resources: resources}, nil
}

func (source *LocalGitSource) Materialize(ctx context.Context, target execution.RepositoryTarget, destination string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	repositoryPath, ok := source.repositories[localGitKey(target.IntegrationID, target.RepositoryID)]
	if !ok {
		return "", "", errors.New("worker local Git source: target is not in the configured repository allowlist")
	}
	if !isHexCommit(target.CommitSHA) {
		return "", "", errors.New("worker local Git source: target commit must be a 40- or 64-character hexadecimal object ID")
	}
	if err := requireEmptyPrivateDirectory(destination); err != nil {
		return "", "", err
	}
	object := target.CommitSHA + "^{commit}"
	verify := source.command(ctx, repositoryPath, "rev-parse", "--verify", "--end-of-options", object)
	verify.Stdout = &limitedBuffer{limit: 256}
	verify.Stderr = io.Discard
	if err := verify.Run(); err != nil {
		return "", "", errors.New("worker local Git source: authorized commit is unavailable in the configured repository")
	}

	if err := source.materializeTree(ctx, repositoryPath, target.CommitSHA, destination); err != nil {
		return "", "", err
	}
	return target.RepositoryID, target.CommitSHA, nil
}

type gitTreeEntry struct {
	objectID string
	name     string
}

func (source *LocalGitSource) materializeTree(ctx context.Context, repositoryPath, commit, destination string) error {
	list := source.command(ctx, repositoryPath, "ls-tree", "-rz", "--full-tree", commit)
	stdout, err := list.StdoutPipe()
	if err != nil {
		return errors.New("worker local Git source: create immutable tree pipe")
	}
	list.Stderr = io.Discard
	if err := list.Start(); err != nil {
		return errors.New("worker local Git source: start immutable tree listing")
	}
	entries, parseErr := readGitTree(ctx, stdout, source.resources.MaxWorkspaceFiles, hardMaxGitTreeMetadataBytes)
	if parseErr != nil && list.Process != nil {
		_ = list.Process.Kill()
	}
	waitErr := list.Wait()
	if parseErr != nil {
		return parseErr
	}
	if waitErr != nil {
		return errors.New("worker local Git source: immutable tree listing failed")
	}
	return source.materializeBlobs(ctx, repositoryPath, entries, destination)
}

func (source *LocalGitSource) command(ctx context.Context, repositoryPath string, arguments ...string) *exec.Cmd {
	base := []string{"--no-replace-objects", "-C", repositoryPath}
	command := exec.CommandContext(ctx, source.gitBinary, append(base, arguments...)...)
	command.Env = []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"LC_ALL=C",
	}
	return command
}

func readGitTree(ctx context.Context, reader io.Reader, maxEntries, maxMetadataBytes int) ([]gitTreeEntry, error) {
	buffered := bufio.NewReader(reader)
	entries := make([]gitTreeEntry, 0, 1024)
	seen := make(map[string]struct{})
	metadataBytes := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		record, err := readDelimitedBounded(buffered, 0, 8192)
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return nil, errors.New("worker local Git source: invalid immutable tree listing")
		}
		if len(entries) >= maxEntries {
			return nil, errors.New("worker local Git source: repository tree exceeds entry limit")
		}
		if len(record) > maxMetadataBytes-metadataBytes {
			return nil, errors.New("worker local Git source: repository tree exceeds metadata limit")
		}
		metadataBytes += len(record)
		tab := bytes.IndexByte(record, '\t')
		if tab < 1 || !utf8.Valid(record[tab+1:]) {
			return nil, errors.New("worker local Git source: invalid immutable tree entry")
		}
		metadata := strings.Fields(string(record[:tab]))
		if len(metadata) != 3 || (metadata[0] != "100644" && metadata[0] != "100755") || metadata[1] != "blob" || !isHexCommit(metadata[2]) {
			return nil, errors.New("worker local Git source: links, submodules, and special tree entries are prohibited")
		}
		name, err := safeTreeName(string(record[tab+1:]))
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, errors.New("worker local Git source: duplicate immutable tree path")
		}
		seen[name] = struct{}{}
		entries = append(entries, gitTreeEntry{objectID: metadata[2], name: name})
	}
}

func (source *LocalGitSource) materializeBlobs(ctx context.Context, repositoryPath string, entries []gitTreeEntry, destination string) error {
	batch := source.command(ctx, repositoryPath, "cat-file", "--batch")
	stdin, err := batch.StdinPipe()
	if err != nil {
		return errors.New("worker local Git source: create immutable blob input")
	}
	stdout, err := batch.StdoutPipe()
	if err != nil {
		return errors.New("worker local Git source: create immutable blob output")
	}
	batch.Stderr = io.Discard
	if err := batch.Start(); err != nil {
		return errors.New("worker local Git source: start immutable blob reader")
	}
	writeErrors := make(chan error, 1)
	go func() {
		defer stdin.Close()
		for _, entry := range entries {
			if _, err := io.WriteString(stdin, entry.objectID+"\n"); err != nil {
				writeErrors <- err
				return
			}
		}
		writeErrors <- nil
	}()
	buffered := bufio.NewReader(stdout)
	total := int64(0)
	var extractErr error
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			extractErr = err
			break
		}
		header, err := readDelimitedBounded(buffered, '\n', 256)
		if err != nil {
			extractErr = errors.New("worker local Git source: invalid immutable blob header")
			break
		}
		fields := strings.Fields(string(header))
		if len(fields) != 3 || fields[0] != entry.objectID || fields[1] != "blob" {
			extractErr = errors.New("worker local Git source: immutable blob identity mismatch")
			break
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 || size > source.resources.MaxWorkspaceFile || total > source.resources.MaxWorkspaceBytes-size {
			extractErr = errors.New("worker local Git source: repository tree exceeds file or total size limit")
			break
		}
		total += size
		targetPath := filepath.Join(destination, filepath.FromSlash(entry.name))
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			extractErr = errors.New("worker local Git source: create tree parent")
			break
		}
		file, err := os.OpenFile(targetPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			extractErr = errors.New("worker local Git source: create tree file")
			break
		}
		_, copyErr := io.CopyN(file, buffered, size)
		closeErr := file.Close()
		separator, separatorErr := buffered.ReadByte()
		if copyErr != nil || closeErr != nil || separatorErr != nil || separator != '\n' {
			extractErr = errors.New("worker local Git source: write immutable blob")
			break
		}
	}
	if extractErr != nil && batch.Process != nil {
		_ = batch.Process.Kill()
	}
	waitErr := batch.Wait()
	writeErr := <-writeErrors
	if extractErr != nil {
		return extractErr
	}
	if writeErr != nil || waitErr != nil {
		return errors.New("worker local Git source: immutable blob reader failed")
	}
	return nil
}

func readDelimitedBounded(reader *bufio.Reader, delimiter byte, limit int) ([]byte, error) {
	value := make([]byte, 0, 128)
	for len(value) <= limit {
		character, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(value) == 0 {
				return nil, io.EOF
			}
			return nil, err
		}
		if character == delimiter {
			return value, nil
		}
		value = append(value, character)
	}
	return nil, errors.New("bounded field exceeded")
}

func safeTreeName(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '\x00') || strings.Contains(name, `\`) {
		return "", errors.New("worker local Git source: unsafe tree path")
	}
	clean := path.Clean(name)
	if clean == "." || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("worker local Git source: unsafe tree path")
	}
	return clean, nil
}

func requireEmptyPrivateDirectory(directory string) error {
	absolute, err := filepath.Abs(strings.TrimSpace(directory))
	if err != nil {
		return errors.New("worker repository source: resolve destination")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return errors.New("worker repository source: destination must be a private non-symlink directory")
	}
	entries, err := os.ReadDir(absolute)
	if err != nil || len(entries) != 0 {
		return errors.New("worker repository source: destination must be empty")
	}
	return nil
}

func isHexCommit(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdefABCDEF", character) {
			return false
		}
	}
	return true
}

func localGitKey(integrationID, repositoryID string) string {
	return integrationID + "\x00" + repositoryID
}

type limitedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (buffer *limitedBuffer) Write(value []byte) (int, error) {
	if buffer.buffer.Len()+len(value) > buffer.limit {
		return 0, errors.New("bounded command output exceeded")
	}
	return buffer.buffer.Write(value)
}

func (buffer *limitedBuffer) String() string { return buffer.buffer.String() }

var _ RepositorySource = (*LocalGitSource)(nil)
