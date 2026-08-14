package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/providerauth"
)

type RepositoryAcquisitionRequest struct {
	Target    execution.RepositoryTarget
	Authority providerauth.RepositoryAuthority
}

// RepositorySource is the provider-specific acquisition seam. It receives a
// control-plane-governed integration/repository/commit and an empty private
// destination. Implementations resolve credentials by IntegrationID and must
// not accept a clone URL or credential from the job.
type RepositorySource interface {
	Materialize(context.Context, RepositoryAcquisitionRequest, string) (repositoryID, commitSHA string, err error)
}

// WorkspaceAcquirer owns short-lived private workspaces while leaving provider
// authentication and transport to RepositorySource implementations.
type WorkspaceAcquirer struct {
	root      string
	source    RepositorySource
	resources ResourcePolicy
}

func NewWorkspaceAcquirer(root string, source RepositorySource) (*WorkspaceAcquirer, error) {
	return NewWorkspaceAcquirerWithPolicy(root, source, DefaultResourcePolicy())
}

func NewWorkspaceAcquirerWithPolicy(root string, source RepositorySource, resources ResourcePolicy) (*WorkspaceAcquirer, error) {
	if source == nil {
		return nil, errors.New("worker acquisition: repository source is required")
	}
	if err := resources.validate(); err != nil {
		return nil, err
	}
	absolute, err := filepath.Abs(strings.TrimSpace(root))
	if err != nil {
		return nil, fmt.Errorf("worker acquisition: resolve workspace root: %w", err)
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("worker acquisition: workspace root must be an existing private non-symlink directory")
	}
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, errors.New("worker acquisition: resolve canonical workspace root")
	}
	canonicalInfo, err := os.Stat(canonical)
	if err != nil || !canonicalInfo.IsDir() || canonicalInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("worker acquisition: canonical workspace root must remain private")
	}
	return &WorkspaceAcquirer{root: filepath.Clean(canonical), source: source, resources: resources}, nil
}

func (acquirer *WorkspaceAcquirer) Acquire(ctx context.Context, request RepositoryAcquisitionRequest) (AcquiredRepository, error) {
	if err := ctx.Err(); err != nil {
		return AcquiredRepository{}, err
	}
	workspace, err := os.MkdirTemp(acquirer.root, "pqcscan-job-")
	if err != nil {
		return AcquiredRepository{}, fmt.Errorf("worker acquisition: create private workspace: %w", err)
	}
	cleanup := func() error { return acquirer.cleanup(workspace) }
	repositoryPath := filepath.Join(workspace, "repository")
	if err := os.Mkdir(repositoryPath, 0o700); err != nil {
		_ = cleanup()
		return AcquiredRepository{}, fmt.Errorf("worker acquisition: create repository destination: %w", err)
	}
	repositoryID, commitSHA, err := acquirer.source.Materialize(ctx, request, repositoryPath)
	if err != nil {
		_ = cleanup()
		return AcquiredRepository{}, fmt.Errorf("worker acquisition: materialize authorized commit: %w", err)
	}
	info, err := os.Lstat(repositoryPath)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		_ = cleanup()
		return AcquiredRepository{}, errors.New("worker acquisition: provider replaced repository destination with an unsafe path")
	}
	if repositoryID != request.Target.RepositoryID || commitSHA != request.Target.CommitSHA {
		_ = cleanup()
		return AcquiredRepository{}, errors.New("worker acquisition: provider resolved a repository or commit outside the authorized target")
	}
	if err := acquirer.inspectRepository(ctx, repositoryPath); err != nil {
		_ = cleanup()
		return AcquiredRepository{}, err
	}
	return AcquiredRepository{Path: repositoryPath, RepositoryID: repositoryID, CommitSHA: commitSHA, Cleanup: cleanup}, nil
}

func (acquirer *WorkspaceAcquirer) inspectRepository(ctx context.Context, repositoryPath string) error {
	files := 0
	directories := 0
	total := int64(0)
	err := filepath.WalkDir(repositoryPath, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == repositoryPath {
			return nil
		}
		if entry.IsDir() {
			directories++
			if directories > acquirer.resources.MaxWorkspaceFiles {
				return ErrWorkspaceLimit
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: repository contains a link or special file", ErrWorkspaceLimit)
		}
		files++
		if files > acquirer.resources.MaxWorkspaceFiles || info.Size() > acquirer.resources.MaxWorkspaceFile || total > acquirer.resources.MaxWorkspaceBytes-info.Size() {
			return ErrWorkspaceLimit
		}
		total += info.Size()
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrWorkspaceLimit) {
			return fmt.Errorf("worker acquisition: %w", err)
		}
		return fmt.Errorf("worker acquisition: inspect materialized repository: %w", err)
	}
	return nil
}

func (acquirer *WorkspaceAcquirer) cleanup(workspace string) error {
	clean := filepath.Clean(workspace)
	if filepath.Dir(clean) != acquirer.root || !strings.HasPrefix(filepath.Base(clean), "pqcscan-job-") {
		return errors.New("worker acquisition: refusing unsafe workspace cleanup target")
	}
	if err := os.RemoveAll(clean); err != nil {
		return fmt.Errorf("worker acquisition: remove private workspace: %w", err)
	}
	return nil
}
