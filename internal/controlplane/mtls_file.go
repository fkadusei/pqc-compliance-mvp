package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const maxWorkloadIdentityFileBytes int64 = 4 << 20

type workloadIdentityFile struct {
	SchemaVersion string             `json:"schema_version"`
	TrustDomain   string             `json:"trust_domain"`
	Identities    []WorkloadIdentity `json:"identities"`
}

// FileWorkloadIdentitySource consumes an atomically replaced, bounded
// enrollment registry. It is a delivery adapter, not an issuer.
type FileWorkloadIdentitySource struct{ Path string }

func (source FileWorkloadIdentitySource) LoadWorkloadIdentities(ctx context.Context) (WorkloadIdentitySnapshot, error) {
	if ctx == nil || ctx.Err() != nil {
		return WorkloadIdentitySnapshot{}, errors.New("workload identity file: unavailable")
	}
	absolute, err := filepath.Abs(strings.TrimSpace(source.Path))
	if err != nil || strings.TrimSpace(source.Path) == "" {
		return WorkloadIdentitySnapshot{}, errors.New("workload identity file: unavailable")
	}
	resolved, before, linkTarget, err := resolveWorkloadIdentityPath(absolute)
	if err != nil || before.Size() < 1 || before.Size() > maxWorkloadIdentityFileBytes {
		return WorkloadIdentitySnapshot{}, errors.New("workload identity file: unavailable")
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o022 != 0 {
		return WorkloadIdentitySnapshot{}, errors.New("workload identity file: unavailable")
	}
	file, err := os.Open(resolved)
	if err != nil {
		return WorkloadIdentitySnapshot{}, errors.New("workload identity file: unavailable")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxWorkloadIdentityFileBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	stable := readErr == nil && statErr == nil && closeErr == nil && int64(len(body)) <= maxWorkloadIdentityFileBytes &&
		os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime() == after.ModTime() && ctx.Err() == nil
	if stable && linkTarget != "" {
		resolvedAfter, afterInfo, afterLink, resolveErr := resolveWorkloadIdentityPath(absolute)
		stable = resolveErr == nil && resolvedAfter == resolved && afterLink == linkTarget && os.SameFile(before, afterInfo)
	}
	if !stable {
		return WorkloadIdentitySnapshot{}, errors.New("workload identity file: unavailable")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var document workloadIdentityFile
	if err := decoder.Decode(&document); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		document.SchemaVersion != WorkloadIdentitySchemaVersion {
		return WorkloadIdentitySnapshot{}, errors.New("workload identity file: unavailable")
	}
	return WorkloadIdentitySnapshot{TrustDomain: document.TrustDomain, Identities: document.Identities}, nil
}

func resolveWorkloadIdentityPath(absolute string) (string, os.FileInfo, string, error) {
	entry, err := os.Lstat(absolute)
	if err != nil {
		return "", nil, "", err
	}
	if entry.Mode().IsRegular() && entry.Mode()&os.ModeSymlink == 0 {
		return absolute, entry, "", nil
	}
	if entry.Mode()&os.ModeSymlink == 0 {
		return "", nil, "", errors.New("unsupported workload identity input")
	}
	linkTarget, err := os.Readlink(absolute)
	if err != nil || linkTarget != filepath.Join("..data", filepath.Base(absolute)) {
		return "", nil, "", errors.New("unsupported workload identity link")
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", nil, "", err
	}
	mountRoot, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", nil, "", err
	}
	relative, err := filepath.Rel(mountRoot, resolved)
	if err != nil || relative == "." || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", nil, "", errors.New("workload identity link escapes mount")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, "", errors.New("workload identity link target is unavailable")
	}
	return resolved, info, linkTarget, nil
}

var _ WorkloadIdentitySource = FileWorkloadIdentitySource{}
