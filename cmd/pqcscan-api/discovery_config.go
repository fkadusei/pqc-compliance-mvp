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

const githubDiscoveryConfigSchemaVersion = "2.0.0"
const developmentWebhookSecretsSchemaVersion = "1.0.0"

type githubDiscoveryFile struct {
	SchemaVersion string                    `json:"schema_version"`
	Hooks         []githubDiscoveryHookFile `json:"hooks"`
}

type githubDiscoveryHookFile struct {
	RouteID          string                              `json:"route_id"`
	OrganizationID   string                              `json:"organization_id"`
	IntegrationID    string                              `json:"integration_id"`
	SecretReferences []discovery.WebhookSecretReference  `json:"secret_references"`
	Repositories     []discovery.GitHubRepositoryMapping `json:"repositories"`
}

type developmentWebhookSecretsFile struct {
	SchemaVersion string                         `json:"schema_version"`
	Secrets       []developmentWebhookSecretFile `json:"secrets"`
}

type developmentWebhookSecretFile struct {
	Reference    string `json:"reference"`
	SecretBase64 string `json:"secret_base64"`
}

func loadGitHubDiscoveryHooks(path string) ([]discovery.GitHubHook, error) {
	body, err := readPrivateConfig(path, "GitHub discovery configuration")
	if err != nil {
		return nil, err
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
		hooks = append(hooks, discovery.GitHubHook{RouteID: entry.RouteID, OrganizationID: entry.OrganizationID,
			IntegrationID: entry.IntegrationID, SecretReferences: entry.SecretReferences, Repositories: entry.Repositories})
	}
	return hooks, nil
}

func loadDevelopmentWebhookSecrets(path string) (*discovery.DevelopmentWebhookSecretResolver, error) {
	body, err := readPrivateConfig(path, "development webhook secret configuration")
	if err != nil {
		return nil, err
	}
	defer zeroConfigBytes(body)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var document developmentWebhookSecretsFile
	if err := decoder.Decode(&document); err != nil {
		return nil, errors.New("decode development webhook secret configuration")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || document.SchemaVersion != developmentWebhookSecretsSchemaVersion ||
		len(document.Secrets) < 1 || len(document.Secrets) > 10000 {
		return nil, errors.New("development webhook secret configuration is invalid or unsupported")
	}
	values := make(map[string][]byte, len(document.Secrets))
	defer func() {
		for _, secret := range values {
			zeroConfigBytes(secret)
		}
	}()
	for _, entry := range document.Secrets {
		secret, decodeErr := base64.StdEncoding.Strict().DecodeString(entry.SecretBase64)
		if decodeErr != nil || len(secret) < 32 || len(secret) > 256 {
			zeroConfigBytes(secret)
			return nil, errors.New("development webhook secret configuration contains invalid material")
		}
		if _, exists := values[entry.Reference]; exists {
			zeroConfigBytes(secret)
			return nil, errors.New("development webhook secret configuration contains a duplicate reference")
		}
		values[entry.Reference] = secret
	}
	return discovery.NewDevelopmentWebhookSecretResolver(values)
}

func readPrivateConfig(path, label string) ([]byte, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("resolve %s file", label)
	}
	before, err := os.Lstat(absolute)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() < 1 || before.Size() > maxCredentialFileBytes {
		return nil, fmt.Errorf("%s must be a bounded regular non-symlink file", label)
	}
	if runtime.GOOS != "windows" && before.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be accessible by group or other users (use chmod 600)", label)
	}
	file, err := os.Open(absolute)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxCredentialFileBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxCredentialFileBytes ||
		!os.SameFile(before, after) || before.Size() != after.Size() || before.ModTime() != after.ModTime() {
		zeroConfigBytes(body)
		return nil, fmt.Errorf("%s changed during validation", label)
	}
	return body, nil
}

func zeroConfigBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
