package localmanaged

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/example/pqcscan/internal/identityprofile"
)

const (
	RuntimeSchemaVersion      = "1.0.0"
	MaximumRuntimeConfigBytes = 16 << 10
	MaximumBlocklistFileBytes = 80 << 20
)

type RuntimeConfig struct {
	SchemaVersion     string                   `json:"schema_version"`
	IdentityProfile   identityprofile.Contract `json:"identity_profile"`
	BlocklistPath     string                   `json:"blocklist_path"`
	Blocklist         BlocklistDescriptor      `json:"blocklist"`
	MaximumConcurrent int                      `json:"maximum_concurrent_verifications"`
}

type RuntimeComposition struct {
	Provider        *Provider
	IdentityProfile identityprofile.Contract
	RouteClasses    []identityprofile.RouteClass
	Blocklist       BlocklistDescriptor
}

type blocklistFile struct {
	SchemaVersion  string   `json:"schema_version"`
	ProfileVersion string   `json:"profile_version"`
	Adapter        string   `json:"adapter"`
	Version        string   `json:"version"`
	ContentDigest  string   `json:"content_digest"`
	Entries        []string `json:"entries"`
}

func ParseRuntimeConfig(body []byte) (RuntimeConfig, error) {
	if len(body) == 0 || len(body) > MaximumRuntimeConfigBytes {
		return RuntimeConfig{}, ErrInvalidContract
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var config RuntimeConfig
	if decoder.Decode(&config) != nil || decoder.Decode(&struct{}{}) != io.EOF || ValidateRuntimeConfig(config) != nil {
		return RuntimeConfig{}, ErrInvalidContract
	}
	return config, nil
}

func ValidateRuntimeConfig(config RuntimeConfig) error {
	if config.SchemaVersion != RuntimeSchemaVersion || identityprofile.ValidateContract(config.IdentityProfile) != nil ||
		(config.IdentityProfile.Deployment != identityprofile.DeploymentProductionAdmin &&
			config.IdentityProfile.Deployment != identityprofile.DeploymentProductionUser) ||
		config.IdentityProfile.PrimaryIdentity != identityprofile.IdentityLocalManaged ||
		ValidateBlocklistDescriptor(config.Blocklist) != nil || config.MaximumConcurrent < 1 ||
		config.MaximumConcurrent > MaximumConcurrentVerifications || config.BlocklistPath == "" ||
		!filepath.IsAbs(config.BlocklistPath) || filepath.Clean(config.BlocklistPath) != config.BlocklistPath {
		return ErrInvalidContract
	}
	return nil
}

func ComposeRuntime(config RuntimeConfig, store Store) (RuntimeComposition, error) {
	if ValidateRuntimeConfig(config) != nil || store == nil {
		return RuntimeComposition{}, ErrInvalidContract
	}
	snapshot, descriptor, err := loadBlocklistFile(config.BlocklistPath)
	if err != nil || descriptor != config.Blocklist {
		return RuntimeComposition{}, ErrUnavailable
	}
	service, err := NewService(snapshot, config.MaximumConcurrent)
	if err != nil {
		return RuntimeComposition{}, ErrUnavailable
	}
	provider, err := NewProvider(store, service)
	if err != nil {
		return RuntimeComposition{}, ErrUnavailable
	}
	routes, err := identityprofile.AllowedRouteClasses(config.IdentityProfile)
	if err != nil {
		return RuntimeComposition{}, ErrUnavailable
	}
	return RuntimeComposition{Provider: provider, IdentityProfile: config.IdentityProfile,
		RouteClasses: append([]identityprofile.RouteClass(nil), routes...), Blocklist: descriptor}, nil
}

func loadBlocklistFile(path string) (*BlocklistSnapshot, BlocklistDescriptor, error) {
	if runtime.GOOS == "windows" {
		return nil, BlocklistDescriptor{}, errors.New("production local blocklist: Windows ACL validation is not implemented")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0o022 != 0 || before.Size() <= 0 || before.Size() > MaximumBlocklistFileBytes {
		return nil, BlocklistDescriptor{}, ErrUnavailable
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, BlocklistDescriptor{}, ErrUnavailable
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, BlocklistDescriptor{}, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(file, MaximumBlocklistFileBytes+1))
	if err != nil || len(body) == 0 || len(body) > MaximumBlocklistFileBytes {
		return nil, BlocklistDescriptor{}, ErrUnavailable
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		zero(body)
		return nil, BlocklistDescriptor{}, ErrUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var value blocklistFile
	if decoder.Decode(&value) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		zero(body)
		return nil, BlocklistDescriptor{}, ErrInvalidContract
	}
	zero(body)
	descriptor := BlocklistDescriptor{SchemaVersion: value.SchemaVersion, ProfileVersion: value.ProfileVersion,
		Adapter: value.Adapter, Version: value.Version, ContentDigest: value.ContentDigest, EntryCount: len(value.Entries)}
	snapshot, err := NewBlocklistSnapshot(descriptor, value.Entries)
	for index := range value.Entries {
		value.Entries[index] = ""
	}
	if err != nil {
		return nil, BlocklistDescriptor{}, ErrInvalidContract
	}
	return snapshot, descriptor, nil
}
