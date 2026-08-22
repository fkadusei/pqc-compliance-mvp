package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/example/pqcscan/internal/secretprovider/vaultkvv2"
	"github.com/example/pqcscan/internal/transporttls"
)

const vaultWebhookConfigSchemaVersion = "1.0.0"

type vaultWebhookConfigFile struct {
	SchemaVersion             string                    `json:"schema_version"`
	BaseURL                   string                    `json:"base_url"`
	AuthMount                 string                    `json:"auth_mount"`
	Role                      string                    `json:"role"`
	RequestTimeoutSeconds     int64                     `json:"request_timeout_seconds"`
	MaximumResponseBytes      int64                     `json:"maximum_response_bytes"`
	TokenRefreshBeforeSeconds int64                     `json:"token_refresh_before_seconds"`
	TLS                       vaultWebhookTLSFile       `json:"tls"`
	Mappings                  []vaultWebhookMappingFile `json:"mappings"`
}

type vaultWebhookTLSFile struct {
	CertificateFile         string `json:"certificate_file"`
	PrivateKeyFile          string `json:"private_key_file"`
	ServerCAFile            string `json:"server_ca_file"`
	ServerName              string `json:"server_name"`
	ExpectedSPIFFEID        string `json:"expected_spiffe_id"`
	ReloadIntervalSeconds   int64  `json:"reload_interval_seconds"`
	RefreshBeforeSeconds    int64  `json:"refresh_before_seconds"`
	MaximumStalenessSeconds int64  `json:"maximum_staleness_seconds"`
}

type vaultWebhookMappingFile struct {
	Reference string `json:"reference"`
	Mount     string `json:"mount"`
	Path      string `json:"path"`
	Field     string `json:"field"`
	Version   int    `json:"version"`
}

func loadVaultWebhookSecrets(path string) (*vaultkvv2.Resolver, error) {
	body, err := readPrivateConfig(path, "Vault webhook secret configuration")
	if err != nil {
		return nil, err
	}
	defer zeroConfigBytes(body)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var document vaultWebhookConfigFile
	if err := decoder.Decode(&document); err != nil {
		return nil, errors.New("decode Vault webhook secret configuration")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || document.SchemaVersion != vaultWebhookConfigSchemaVersion ||
		document.RequestTimeoutSeconds < 1 || document.RequestTimeoutSeconds > 30 ||
		document.MaximumResponseBytes < 4096 || document.MaximumResponseBytes > 1<<20 ||
		document.TokenRefreshBeforeSeconds < 5 || document.TokenRefreshBeforeSeconds > 300 ||
		document.TLS.ReloadIntervalSeconds < 1 || document.TLS.ReloadIntervalSeconds > 3600 ||
		document.TLS.RefreshBeforeSeconds < 1 || document.TLS.RefreshBeforeSeconds > 86400 ||
		document.TLS.MaximumStalenessSeconds < 1 || document.TLS.MaximumStalenessSeconds > 86400 {
		return nil, errors.New("Vault webhook secret configuration is invalid or unsupported")
	}
	mappings := make([]vaultkvv2.Mapping, len(document.Mappings))
	for index, mapping := range document.Mappings {
		mappings[index] = vaultkvv2.Mapping{Reference: mapping.Reference, Mount: mapping.Mount, Path: mapping.Path,
			Field: mapping.Field, Version: mapping.Version}
	}
	manager, err := transporttls.NewClientLifecycle(context.Background(), transporttls.FileClientSource{
		CertificateFile: document.TLS.CertificateFile, PrivateKeyFile: document.TLS.PrivateKeyFile,
		ServerCAFile: document.TLS.ServerCAFile, ServerName: document.TLS.ServerName}, document.TLS.ExpectedSPIFFEID,
		transporttls.LifecycleConfig{ReloadInterval: time.Duration(document.TLS.ReloadIntervalSeconds) * time.Second,
			RefreshBefore: time.Duration(document.TLS.RefreshBeforeSeconds) * time.Second,
			MaxStaleness:  time.Duration(document.TLS.MaximumStalenessSeconds) * time.Second})
	if err != nil {
		return nil, errors.New("Vault webhook secret TLS configuration unavailable")
	}
	transport, err := transporttls.NewLifecycleHTTPTransport(manager)
	if err != nil {
		return nil, errors.New("Vault webhook secret transport unavailable")
	}
	resolver, err := vaultkvv2.New(vaultkvv2.Config{BaseURL: document.BaseURL, AuthMount: document.AuthMount,
		Role: document.Role, Mappings: mappings, RequestTimeout: time.Duration(document.RequestTimeoutSeconds) * time.Second,
		MaximumResponseBytes: document.MaximumResponseBytes,
		TokenRefreshBefore:   time.Duration(document.TokenRefreshBeforeSeconds) * time.Second}, transport, time.Now)
	if err != nil {
		return nil, errors.New("Vault webhook secret resolver configuration invalid")
	}
	return resolver, nil
}
