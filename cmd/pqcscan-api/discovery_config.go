package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/example/pqcscan/internal/discovery"
)

const githubDiscoveryConfigSchemaVersion = "1.0.0"

type githubDiscoveryFile struct {
	SchemaVersion string                    `json:"schema_version"`
	Hooks         []githubDiscoveryHookFile `json:"hooks"`
}

type githubDiscoveryHookFile struct {
	RouteID        string                              `json:"route_id"`
	OrganizationID string                              `json:"organization_id"`
	IntegrationID  string                              `json:"integration_id"`
	SecretBase64   string                              `json:"secret_base64"`
	Repositories   []discovery.GitHubRepositoryMapping `json:"repositories"`
}

func loadGitHubDiscoveryHooks(path string) ([]discovery.GitHubHook, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return nil, errors.New("resolve GitHub discovery configuration file")
	}
	before, err := os.Lstat(absolute)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() < 1 || before.Size() > maxCredentialFileBytes {
		return nil, errors.New("GitHub discovery configuration must be a bounded regular non-symlink file")
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("GitHub discovery configuration must not be accessible by group or other users (use chmod 600)")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return nil, fmt.Errorf("open GitHub discovery configuration: %w", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxCredentialFileBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxCredentialFileBytes ||
		!os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		return nil, errors.New("GitHub discovery configuration changed during validation")
	}
	defer zeroConfigBytes(body)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var document githubDiscoveryFile
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("decode GitHub discovery configuration: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || document.SchemaVersion != githubDiscoveryConfigSchemaVersion {
		return nil, errors.New("GitHub discovery configuration has trailing data or unsupported schema")
	}
	if len(document.Hooks) < 1 || len(document.Hooks) > 10000 {
		return nil, errors.New("GitHub discovery configuration must contain between 1 and 10000 hooks")
	}
	hooks := make([]discovery.GitHubHook, 0, len(document.Hooks))
	for _, entry := range document.Hooks {
		secret, err := base64.StdEncoding.Strict().DecodeString(entry.SecretBase64)
		if err != nil || len(secret) < 32 || len(secret) > 256 {
			zeroConfigBytes(secret)
			return nil, errors.New("GitHub discovery configuration contains an invalid webhook secret")
		}
		hooks = append(hooks, discovery.GitHubHook{RouteID: entry.RouteID, OrganizationID: entry.OrganizationID,
			IntegrationID: entry.IntegrationID, Secret: secret, Repositories: entry.Repositories})
	}
	if _, err := discovery.NewGitHubAdapter(hooks); err != nil {
		for index := range hooks {
			zeroConfigBytes(hooks[index].Secret)
		}
		return nil, err
	}
	return hooks, nil
}

func zeroConfigBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
