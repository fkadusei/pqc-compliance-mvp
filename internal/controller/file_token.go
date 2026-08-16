package controller

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxTokenFileBytes int64 = 4096

// NewFileTokenSource is an evaluation-only rotating bearer source. Production
// deployments use the mTLS workload profile instead.
func NewFileTokenSource(path string) (TokenSource, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return nil, errors.New("discovery controller credentials: invalid token file")
	}
	canonical, err := validatePrivateFile(absolute)
	if err != nil {
		return nil, err
	}
	if _, err := readToken(canonical); err != nil {
		return nil, err
	}
	return func(ctx context.Context) (string, error) {
		if ctx == nil || ctx.Err() != nil {
			return "", errors.New("discovery controller credentials: read cancelled")
		}
		return readToken(canonical)
	}, nil
}

func validatePrivateFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Mode().Perm()&0o077 != 0 || info.Size() < 1 || info.Size() > maxTokenFileBytes {
		return "", errors.New("discovery controller credentials: token file must be private, bounded, regular, and non-symlink")
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", errors.New("discovery controller credentials: token path cannot be resolved")
	}
	canonicalInfo, err := os.Stat(canonical)
	if err != nil || !canonicalInfo.Mode().IsRegular() || canonicalInfo.Mode().Perm()&0o077 != 0 ||
		canonicalInfo.Size() < 1 || canonicalInfo.Size() > maxTokenFileBytes {
		return "", errors.New("discovery controller credentials: canonical token file is unsafe")
	}
	return filepath.Clean(canonical), nil
}

func readToken(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o077 != 0 ||
		before.Size() < 1 || before.Size() > maxTokenFileBytes {
		return "", errors.New("discovery controller credentials: token file is unavailable")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("discovery controller credentials: token file is unavailable")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxTokenFileBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	defer zeroBytes(body)
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxTokenFileBytes || !os.SameFile(before, after) ||
		before.Size() != after.Size() || !after.Mode().IsRegular() || after.Mode().Perm()&0o077 != 0 ||
		after.Size() < 1 || after.Size() > maxTokenFileBytes {
		return "", errors.New("discovery controller credentials: token file changed during validation")
	}
	token := strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r")
	if len(token) < 32 || len(token) > int(maxTokenFileBytes) || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("discovery controller credentials: token file contains invalid material")
	}
	return token, nil
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
