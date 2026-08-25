// Package runtimeprep creates the private filesystem leaves required by
// PQCScan workloads. It receives only deployment-governed paths and never
// reads target content, credentials, keys, or policy state.
package runtimeprep

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const maxPathBytes = 4096

type Config struct {
	WorkspaceDirectory string
	OutboxDirectory    string
}

func Prepare(ctx context.Context, config Config) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("runtime preparation: active context is required")
	}
	workspace, err := validateTarget(config.WorkspaceDirectory)
	if err != nil {
		return err
	}
	outbox, err := validateTarget(config.OutboxDirectory)
	if err != nil || workspace == outbox {
		return errors.New("runtime preparation: two distinct safe directories are required")
	}
	createdWorkspace, err := prepareOne(ctx, workspace)
	if err != nil {
		return err
	}
	if _, err := prepareOne(ctx, outbox); err != nil {
		if createdWorkspace {
			_ = os.Remove(workspace)
		}
		return err
	}
	return nil
}

func validateTarget(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > maxPathBytes || trimmed != value || !filepath.IsAbs(trimmed) {
		return "", errors.New("runtime preparation: absolute bounded paths are required")
	}
	clean := filepath.Clean(trimmed)
	volume := filepath.VolumeName(clean)
	root := string(filepath.Separator)
	if volume != "" {
		root = volume + string(filepath.Separator)
	}
	if clean != trimmed || clean == root || filepath.Base(clean) == "." || filepath.Base(clean) == string(filepath.Separator) {
		return "", errors.New("runtime preparation: absolute bounded paths are required")
	}
	return clean, nil
}

func prepareOne(ctx context.Context, target string) (bool, error) {
	if ctx.Err() != nil {
		return false, errors.New("runtime preparation: cancelled")
	}
	parent := filepath.Dir(target)
	parentEntry, err := os.Lstat(parent)
	if err != nil || !parentEntry.IsDir() || parentEntry.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("runtime preparation: stable existing parent required")
	}
	canonicalParent, err := filepath.EvalSymlinks(parent)
	if err != nil || !filepath.IsAbs(canonicalParent) {
		return false, errors.New("runtime preparation: stable existing parent required")
	}
	entry, err := os.Lstat(target)
	created := false
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(target, 0o700); err != nil {
			return false, errors.New("runtime preparation: create private directory")
		}
		created = true
		entry, err = os.Lstat(target)
	}
	if err != nil || !entry.IsDir() || entry.Mode()&os.ModeSymlink != 0 || !ownedByCurrentUser(entry) {
		if created {
			_ = os.Remove(target)
		}
		return false, errors.New("runtime preparation: private directory unavailable")
	}
	if runtime.GOOS != "windows" && entry.Mode().Perm() != 0o700 {
		if created {
			_ = os.Remove(target)
		}
		return false, errors.New("runtime preparation: private directory must have mode 0700")
	}
	canonicalTarget, err := filepath.EvalSymlinks(target)
	canonicalParentAfter, parentErr := filepath.EvalSymlinks(parent)
	if err != nil || parentErr != nil || canonicalParentAfter != canonicalParent || filepath.Dir(canonicalTarget) != canonicalParent || ctx.Err() != nil {
		if created {
			_ = os.Remove(target)
		}
		return false, errors.New("runtime preparation: private directory changed during validation")
	}
	return created, nil
}
