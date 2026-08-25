package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	cloudkms "cloud.google.com/go/kms/apiv1"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/keyprovider/awskms"
	"github.com/example/pqcscan/internal/keyprovider/gcpkms"
	"github.com/example/pqcscan/internal/peeridentity"
	"github.com/example/pqcscan/internal/runtimeprep"
	"github.com/example/pqcscan/internal/transporttls"
	"github.com/example/pqcscan/internal/worker"
)

const maxWorkerConfigBytes int64 = 1 << 20

const (
	workerConfigSchemaV1                   = "1.0.0"
	workerConfigSchemaV2                   = "2.0.0"
	credentialBrokerAdapterUnixPeerV1      = "unix_peer_credentials_v1"
	credentialBrokerAdapterMutualTLSHTTPV1 = "mtls_http_v1"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(output, app.Version)
		return nil
	}
	if len(args) > 0 && args[0] == "init-development" {
		return initDevelopment(args[1:], output, errorOutput)
	}
	if len(args) > 0 && args[0] == "init-runtime" {
		return initRuntime(ctx, args[1:], output, errorOutput)
	}
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: pqcscan-worker run --config FILE | pqcscan-worker init-runtime --workspace-directory DIR --outbox-directory DIR | pqcscan-worker init-development --token-file FILE --signing-file FILE | pqcscan-worker version")
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	configPath := flags.String("config", "", "worker configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*configPath) == "" {
		return errors.New("usage: pqcscan-worker run --config FILE")
	}
	config, err := loadWorkerConfig(*configPath)
	if err != nil {
		return err
	}
	monitor := newWorkerMonitor()
	resources := &runtimeResources{}
	defer resources.Close()
	supervisor, err := buildSupervisorContextWithResources(ctx, config, observerGroup{newJSONObserver(output), monitor}, resources)
	if err != nil {
		return err
	}
	return runWorkerServices(ctx, supervisor, config.Health, monitor)
}

func initRuntime(ctx context.Context, args []string, output, errorOutput io.Writer) error {
	flags := flag.NewFlagSet("init-runtime", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	workspace := flags.String("workspace-directory", "", "private worker workspace directory")
	outbox := flags.String("outbox-directory", "", "private worker outbox directory")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || strings.TrimSpace(*workspace) == "" || strings.TrimSpace(*outbox) == "" {
		return errors.New("usage: pqcscan-worker init-runtime --workspace-directory DIR --outbox-directory DIR")
	}
	if err := runtimeprep.Prepare(ctx, runtimeprep.Config{WorkspaceDirectory: *workspace, OutboxDirectory: *outbox}); err != nil {
		return err
	}
	fmt.Fprintln(output, "worker runtime ready")
	return nil
}

func initDevelopment(args []string, output, errorOutput io.Writer) error {
	flags := flag.NewFlagSet("init-development", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	tokenPath := flags.String("token-file", "", "new private token file")
	signingPath := flags.String("signing-file", "", "new private development signing file")
	mlKeyID := flags.String("ml-key-id", "ml-dev-001", "registered ML-DSA-65 key ID")
	edKeyID := flags.String("ed-key-id", "ed-dev-001", "registered Ed25519 key ID")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || strings.TrimSpace(*tokenPath) == "" || strings.TrimSpace(*signingPath) == "" {
		return errors.New("usage: pqcscan-worker init-development --token-file FILE --signing-file FILE [--ml-key-id ID] [--ed-key-id ID]")
	}
	if !validKeyID(*mlKeyID) || !validKeyID(*edKeyID) || *mlKeyID == *edKeyID {
		return errors.New("worker development setup: key IDs must be distinct bounded identifiers")
	}
	tokenBytes := make([]byte, 32)
	mlSeed := make([]byte, mldsa65.SeedSize)
	edSeed := make([]byte, ed25519.SeedSize)
	defer zero(tokenBytes)
	defer zero(mlSeed)
	defer zero(edSeed)
	if _, err := io.ReadFull(cryptorand.Reader, tokenBytes); err != nil {
		return errors.New("worker development setup: generate token")
	}
	if _, err := io.ReadFull(cryptorand.Reader, mlSeed); err != nil {
		return errors.New("worker development setup: generate ML-DSA seed")
	}
	if _, err := io.ReadFull(cryptorand.Reader, edSeed); err != nil {
		return errors.New("worker development setup: generate Ed25519 seed")
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes) + "\n"
	document := map[string]any{
		"schema_version": "1.0.0",
		"ml_dsa_65":      map[string]string{"key_id": *mlKeyID, "seed_base64": base64.StdEncoding.EncodeToString(mlSeed)},
		"ed25519":        map[string]string{"key_id": *edKeyID, "seed_base64": base64.StdEncoding.EncodeToString(edSeed)},
	}
	signingBody, err := json.Marshal(document)
	if err != nil {
		return errors.New("worker development setup: encode signing keys")
	}
	defer zero(signingBody)
	if err := writeTwoPrivateFiles(*tokenPath, []byte(token), *signingPath, append(signingBody, '\n')); err != nil {
		return err
	}
	var mlSeedArray [mldsa65.SeedSize]byte
	copy(mlSeedArray[:], mlSeed)
	mlPublic, _ := mldsa65.NewKeyFromSeed(&mlSeedArray)
	edPublic := ed25519.NewKeyFromSeed(edSeed).Public().(ed25519.PublicKey)
	publicKeys := struct {
		Message string `json:"message"`
		Keys    []struct {
			KeyID           string `json:"key_id"`
			Algorithm       string `json:"algorithm"`
			PublicKeyBase64 string `json:"public_key_base64"`
		} `json:"public_keys_to_register"`
	}{Message: "Development worker credentials created"}
	publicKeys.Keys = append(publicKeys.Keys,
		struct {
			KeyID           string `json:"key_id"`
			Algorithm       string `json:"algorithm"`
			PublicKeyBase64 string `json:"public_key_base64"`
		}{*mlKeyID, execution.SignatureMLDSA65, base64.StdEncoding.EncodeToString(mlPublic.Bytes())},
		struct {
			KeyID           string `json:"key_id"`
			Algorithm       string `json:"algorithm"`
			PublicKeyBase64 string `json:"public_key_base64"`
		}{*edKeyID, execution.SignatureEd25519, base64.StdEncoding.EncodeToString(edPublic)},
	)
	if err := json.NewEncoder(output).Encode(publicKeys); err != nil {
		return errors.New("worker development setup: write public registration material")
	}
	return nil
}

func validKeyID(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for index, character := range value {
		allowed := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || index > 0 && strings.ContainsRune("._:/-", character)
		if !allowed {
			return false
		}
	}
	return true
}

func writeTwoPrivateFiles(firstPath string, firstBody []byte, secondPath string, secondBody []byte) error {
	firstAbsolute, err := filepath.Abs(strings.TrimSpace(firstPath))
	if err != nil {
		return errors.New("worker development setup: resolve token path")
	}
	secondAbsolute, err := filepath.Abs(strings.TrimSpace(secondPath))
	if err != nil || firstAbsolute == secondAbsolute {
		return errors.New("worker development setup: signing path must be distinct")
	}
	first, err := os.OpenFile(firstAbsolute, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("worker development setup: token file must not already exist")
	}
	second, err := os.OpenFile(secondAbsolute, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = first.Close()
		_ = os.Remove(firstAbsolute)
		return errors.New("worker development setup: signing file must not already exist")
	}
	failed := func() {
		_ = first.Close()
		_ = second.Close()
		_ = os.Remove(firstAbsolute)
		_ = os.Remove(secondAbsolute)
	}
	if _, err := first.Write(firstBody); err != nil {
		failed()
		return errors.New("worker development setup: write token file")
	}
	if _, err := second.Write(secondBody); err != nil {
		failed()
		return errors.New("worker development setup: write signing file")
	}
	if err := first.Sync(); err != nil {
		failed()
		return errors.New("worker development setup: sync token file")
	}
	if err := second.Sync(); err != nil {
		failed()
		return errors.New("worker development setup: sync signing file")
	}
	if err := first.Close(); err != nil {
		_ = second.Close()
		return errors.New("worker development setup: close token file")
	}
	if err := second.Close(); err != nil {
		return errors.New("worker development setup: close signing file")
	}
	return nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

type workerFileConfig struct {
	SchemaVersion    string                 `json:"schema_version"`
	ControlPlane     controlPlaneFileConfig `json:"control_plane"`
	Runner           runnerFileConfig       `json:"runner"`
	Storage          storageFileConfig      `json:"storage"`
	Resources        resourceFileConfig     `json:"resources"`
	Health           healthFileConfig       `json:"health"`
	Signing          signingFileConfig      `json:"signing"`
	RepositorySource repositorySourceConfig `json:"repository_source"`
}

type controlPlaneFileConfig struct {
	BaseURL                string               `json:"base_url"`
	AllowPlaintextLoopback bool                 `json:"allow_plaintext_loopback"`
	Authentication         string               `json:"authentication,omitempty"`
	TokenFile              string               `json:"token_file,omitempty"`
	TLS                    *clientTLSFileConfig `json:"tls,omitempty"`
	RequestTimeoutSeconds  int                  `json:"request_timeout_seconds"`
	MaxResponseBytes       int64                `json:"max_response_bytes"`
}

type clientTLSFileConfig struct {
	CertificateFile       string `json:"certificate_file"`
	PrivateKeyFile        string `json:"private_key_file"`
	ServerCAFile          string `json:"server_ca_file"`
	ServerName            string `json:"server_name"`
	ExpectedSPIFFEID      string `json:"expected_spiffe_id"`
	ReloadIntervalSeconds int    `json:"reload_interval_seconds,omitempty"`
	RefreshBeforeSeconds  int    `json:"refresh_before_seconds,omitempty"`
	MaxStalenessSeconds   int    `json:"max_staleness_seconds,omitempty"`
}

type runnerFileConfig struct {
	ID                              string                  `json:"id"`
	Mode                            execution.ExecutionMode `json:"mode"`
	LeaseTTLSeconds                 int                     `json:"lease_ttl_seconds"`
	HeartbeatIntervalSeconds        int                     `json:"heartbeat_interval_seconds,omitempty"`
	PollIntervalMilliseconds        int                     `json:"poll_interval_milliseconds"`
	InitialErrorBackoffMilliseconds int                     `json:"initial_error_backoff_milliseconds"`
	MaximumErrorBackoffMilliseconds int                     `json:"maximum_error_backoff_milliseconds"`
	ShutdownGraceSeconds            int                     `json:"shutdown_grace_seconds"`
	ShutdownAbortWaitSeconds        int                     `json:"shutdown_abort_wait_seconds"`
	MaxConsecutiveErrors            int                     `json:"max_consecutive_errors"`
}

type storageFileConfig struct {
	WorkspaceRoot    string `json:"workspace_root"`
	OutboxDirectory  string `json:"outbox_directory"`
	OutboxMaxEntries int    `json:"outbox_max_entries"`
}

type resourceFileConfig struct {
	MaxJobRuntimeSeconds int   `json:"max_job_runtime_seconds"`
	MaxWorkspaceFiles    int   `json:"max_workspace_files"`
	MaxWorkspaceFile     int64 `json:"max_workspace_file_bytes"`
	MaxWorkspaceBytes    int64 `json:"max_workspace_bytes"`
	MaxOutboxFileBytes   int64 `json:"max_outbox_file_bytes"`
	MaxOutboxBytes       int64 `json:"max_outbox_bytes"`
}

type healthFileConfig struct {
	ListenAddress    string `json:"listen_address"`
	AllowNonLoopback bool   `json:"allow_non_loopback"`
}

type signingFileConfig struct {
	Adapter            string                    `json:"adapter"`
	DevelopmentKeyFile string                    `json:"development_key_file,omitempty"`
	AWSKMS             *awsKMSFileConfig         `json:"aws_kms,omitempty"`
	GoogleCloudKMS     *googleCloudKMSFileConfig `json:"google_cloud_kms,omitempty"`
}

type awsKMSFileConfig struct {
	Region                       string              `json:"region"`
	InitializationTimeoutSeconds int                 `json:"initialization_timeout_seconds"`
	OperationTimeoutSeconds      int                 `json:"operation_timeout_seconds"`
	MLDSA65                      awsKMSKeyFileConfig `json:"ml_dsa_65"`
	Ed25519                      awsKMSKeyFileConfig `json:"ed25519"`
}

type awsKMSKeyFileConfig struct {
	RegisteredKeyID string `json:"registered_key_id"`
	KMSKeyARN       string `json:"kms_key_arn"`
}

type googleCloudKMSFileConfig struct {
	InitializationTimeoutSeconds int                         `json:"initialization_timeout_seconds"`
	OperationTimeoutSeconds      int                         `json:"operation_timeout_seconds"`
	MLDSA65                      googleCloudKMSKeyFileConfig `json:"ml_dsa_65"`
	Ed25519                      googleCloudKMSKeyFileConfig `json:"ed25519"`
}

type googleCloudKMSKeyFileConfig struct {
	RegisteredKeyID string `json:"registered_key_id"`
	KeyVersionName  string `json:"crypto_key_version"`
	ProtectionLevel string `json:"protection_level"`
}

type repositorySourceConfig struct {
	Adapter           string                        `json:"adapter"`
	GitBinary         string                        `json:"git_binary"`
	LocalRepositories []worker.LocalGitRepository   `json:"local_repositories"`
	GitHub            *githubRepositorySourceConfig `json:"github,omitempty"`
}

type githubRepositorySourceConfig struct {
	APIBaseURL                     string                    `json:"api_base_url"`
	APIVersion                     string                    `json:"api_version"`
	AllowPlaintextLoopback         bool                      `json:"allow_plaintext_loopback"`
	RequestTimeoutSeconds          int                       `json:"request_timeout_seconds"`
	CredentialBrokerSocket         string                    `json:"credential_broker_socket,omitempty"`
	CredentialBrokerTimeoutSeconds int                       `json:"credential_broker_timeout_seconds,omitempty"`
	CredentialBrokerPeerIdentity   peerIdentityConfig        `json:"credential_broker_peer_identity,omitempty"`
	CredentialBroker               *credentialBrokerConfig   `json:"credential_broker,omitempty"`
	Repositories                   []worker.GitHubRepository `json:"repositories"`
}

type credentialBrokerConfig struct {
	Adapter        string                      `json:"adapter"`
	TimeoutSeconds int                         `json:"timeout_seconds"`
	Unix           *unixCredentialBrokerConfig `json:"unix,omitempty"`
	MTLS           *mtlsCredentialBrokerConfig `json:"mtls,omitempty"`
}

type unixCredentialBrokerConfig struct {
	SocketPath   string             `json:"socket_path"`
	PeerIdentity peerIdentityConfig `json:"peer_identity"`
}

type mtlsCredentialBrokerConfig struct {
	BaseURL                string               `json:"base_url"`
	ExpectedServerSPIFFEID string               `json:"expected_server_spiffe_id"`
	TLS                    *clientTLSFileConfig `json:"tls"`
}

type peerIdentityConfig struct {
	Adapter     string  `json:"adapter"`
	ExpectedUID *uint32 `json:"expected_uid"`
	ExpectedGID *uint32 `json:"expected_gid"`
}

func loadWorkerConfig(path string) (workerFileConfig, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return workerFileConfig{}, errors.New("worker config: resolve configuration path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 || info.Size() < 1 || info.Size() > maxWorkerConfigBytes {
		return workerFileConfig{}, errors.New("worker config: file must be a bounded non-symlink regular file that is not group/other writable")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return workerFileConfig{}, errors.New("worker config: read configuration file")
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm()&0o022 != 0 || openedInfo.Size() < 1 || openedInfo.Size() > maxWorkerConfigBytes {
		return workerFileConfig{}, errors.New("worker config: file changed during validation")
	}
	body, err := io.ReadAll(io.LimitReader(file, maxWorkerConfigBytes+1))
	if err != nil || int64(len(body)) > maxWorkerConfigBytes {
		return workerFileConfig{}, errors.New("worker config: read configuration file")
	}
	var config workerFileConfig
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return workerFileConfig{}, errors.New("worker config: invalid configuration JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return workerFileConfig{}, errors.New("worker config: file must contain exactly one JSON value")
	}
	if config.SchemaVersion != workerConfigSchemaV1 && config.SchemaVersion != workerConfigSchemaV2 {
		return workerFileConfig{}, errors.New("worker config: unsupported schema version")
	}
	return config, nil
}

func buildSupervisor(config workerFileConfig, observer worker.LifecycleObserver) (*worker.Supervisor, error) {
	return buildSupervisorContext(context.Background(), config, observer)
}

func buildSupervisorContext(ctx context.Context, config workerFileConfig, observer worker.LifecycleObserver) (*worker.Supervisor, error) {
	return buildSupervisorContextWithResources(ctx, config, observer, nil)
}

func buildSupervisorContextWithResources(ctx context.Context, config workerFileConfig, observer worker.LifecycleObserver, runtime *runtimeResources) (*worker.Supervisor, error) {
	if config.Signing.Adapter != "development_file" && config.Signing.Adapter != "aws_kms" && config.Signing.Adapter != "google_cloud_kms" {
		return nil, errors.New("worker config: signing adapter must be development_file, aws_kms, or google_cloud_kms")
	}
	if config.RepositorySource.Adapter != "local_git" && config.RepositorySource.Adapter != "github_api" {
		return nil, errors.New("worker config: repository adapter must be local_git or github_api")
	}
	if config.Resources.MaxJobRuntimeSeconds < 1 || config.Resources.MaxJobRuntimeSeconds > 24*60*60 {
		return nil, errors.New("worker config: maximum job runtime must be between 1 second and 24 hours")
	}
	resources := worker.ResourcePolicy{
		MaxJobRuntime:      time.Duration(config.Resources.MaxJobRuntimeSeconds) * time.Second,
		MaxWorkspaceFiles:  config.Resources.MaxWorkspaceFiles,
		MaxWorkspaceFile:   config.Resources.MaxWorkspaceFile,
		MaxWorkspaceBytes:  config.Resources.MaxWorkspaceBytes,
		MaxOutboxEntries:   config.Storage.OutboxMaxEntries,
		MaxOutboxFileBytes: config.Resources.MaxOutboxFileBytes,
		MaxOutboxBytes:     config.Resources.MaxOutboxBytes,
	}
	if err := worker.ValidateResourcePolicy(resources); err != nil {
		return nil, err
	}
	if config.RepositorySource.Adapter == "local_git" && config.RepositorySource.GitHub != nil {
		return nil, errors.New("worker config: local_git adapter must not include GitHub configuration")
	}
	if config.RepositorySource.Adapter == "github_api" {
		github := config.RepositorySource.GitHub
		if github == nil || config.RepositorySource.GitBinary != "" || len(config.RepositorySource.LocalRepositories) != 0 {
			return nil, errors.New("worker config: github_api requires only the GitHub repository configuration")
		}
		if github.RequestTimeoutSeconds < 1 || github.RequestTimeoutSeconds > 120 {
			return nil, errors.New("worker config: GitHub timeout is outside reviewed bounds")
		}
	}
	requestTimeout := time.Duration(config.ControlPlane.RequestTimeoutSeconds) * time.Second
	authentication := config.ControlPlane.Authentication
	if authentication == "" {
		authentication = worker.HTTPAuthenticationDevelopmentBearer
	}
	client := &http.Client{Timeout: requestTimeout}
	var tokenSource worker.TokenSource
	var err error
	switch authentication {
	case worker.HTTPAuthenticationDevelopmentBearer:
		if config.ControlPlane.TLS != nil {
			return nil, errors.New("worker config: development_bearer must not include an mTLS client configuration")
		}
		tokenSource, err = worker.NewFileTokenSource(config.ControlPlane.TokenFile)
		if err != nil {
			return nil, err
		}
	case worker.HTTPAuthenticationMTLS:
		if config.ControlPlane.TLS == nil || strings.TrimSpace(config.ControlPlane.TokenFile) != "" {
			return nil, errors.New("worker config: mtls requires TLS certificate settings and forbids token_file")
		}
		lifecycleConfig, lifecycleErr := clientLifecycleConfig(config.ControlPlane.TLS)
		if lifecycleErr != nil {
			return nil, lifecycleErr
		}
		manager, tlsErr := transporttls.NewClientLifecycle(context.Background(), transporttls.FileClientSource{
			CertificateFile: config.ControlPlane.TLS.CertificateFile, PrivateKeyFile: config.ControlPlane.TLS.PrivateKeyFile,
			ServerCAFile: config.ControlPlane.TLS.ServerCAFile, ServerName: config.ControlPlane.TLS.ServerName},
			config.ControlPlane.TLS.ExpectedSPIFFEID, lifecycleConfig)
		if tlsErr != nil {
			return nil, tlsErr
		}
		transport, transportErr := transporttls.NewLifecycleHTTPTransport(manager)
		if transportErr != nil {
			return nil, transportErr
		}
		client.Transport = transport
	default:
		return nil, errors.New("worker config: control-plane authentication must be development_bearer or mtls")
	}
	control, err := worker.NewHTTPControlPlane(worker.HTTPControlPlaneConfig{
		BaseURL: config.ControlPlane.BaseURL, Client: client, Authentication: authentication, TokenSource: tokenSource,
		AllowPlaintextLoopback: config.ControlPlane.AllowPlaintextLoopback, MaxResponseBytes: config.ControlPlane.MaxResponseBytes,
	})
	if err != nil {
		return nil, err
	}
	var source worker.RepositorySource
	switch config.RepositorySource.Adapter {
	case "local_git":
		source, err = worker.NewLocalGitSourceWithPolicy(config.RepositorySource.GitBinary, config.RepositorySource.LocalRepositories, resources)
	case "github_api":
		github := config.RepositorySource.GitHub
		broker, brokerErr := buildWorkerCredentialBroker(ctx, config.SchemaVersion, github)
		if brokerErr != nil {
			return nil, brokerErr
		}
		source, err = worker.NewGitHubAPISource(worker.GitHubAPISourceConfig{
			BaseURL:                github.APIBaseURL,
			APIVersion:             github.APIVersion,
			AllowPlaintextLoopback: github.AllowPlaintextLoopback,
			Client:                 &http.Client{Timeout: time.Duration(github.RequestTimeoutSeconds) * time.Second},
			Credentials:            broker,
			Repositories:           github.Repositories,
			Resources:              resources,
			Now:                    time.Now,
		})
	default:
		return nil, errors.New("worker config: repository adapter must be local_git or github_api")
	}
	if err != nil {
		return nil, err
	}
	acquirer, err := worker.NewWorkspaceAcquirerWithPolicy(config.Storage.WorkspaceRoot, source, resources)
	if err != nil {
		return nil, err
	}
	outbox, err := worker.NewFileOutboxWithPolicy(config.Storage.OutboxDirectory, resources)
	if err != nil {
		return nil, err
	}
	var signer worker.HybridSigner
	switch config.Signing.Adapter {
	case "development_file":
		if config.Signing.AWSKMS != nil || config.Signing.GoogleCloudKMS != nil || strings.TrimSpace(config.Signing.DevelopmentKeyFile) == "" {
			return nil, errors.New("worker config: development_file signing requires only development_key_file")
		}
		signer, err = worker.NewDevelopmentFileHybridSigner(config.Signing.DevelopmentKeyFile)
	case "aws_kms":
		if strings.TrimSpace(config.Signing.DevelopmentKeyFile) != "" || config.Signing.AWSKMS == nil || config.Signing.GoogleCloudKMS != nil {
			return nil, errors.New("worker config: aws_kms signing requires only aws_kms settings")
		}
		awsSettings := config.Signing.AWSKMS
		if !validAWSRegion(awsSettings.Region) || awsSettings.InitializationTimeoutSeconds < 1 || awsSettings.InitializationTimeoutSeconds > 60 ||
			awsSettings.OperationTimeoutSeconds < 1 || awsSettings.OperationTimeoutSeconds > 60 ||
			awsSettings.MLDSA65.RegisteredKeyID == awsSettings.Ed25519.RegisteredKeyID || awsSettings.MLDSA65.KMSKeyARN == awsSettings.Ed25519.KMSKeyARN ||
			!kmsKeyARNMatchesRegion(awsSettings.MLDSA65.KMSKeyARN, awsSettings.Region) || !kmsKeyARNMatchesRegion(awsSettings.Ed25519.KMSKeyARN, awsSettings.Region) {
			return nil, errors.New("worker config: AWS KMS key, region, or timeout settings are invalid")
		}
		initializationContext, cancel := context.WithTimeout(ctx, time.Duration(awsSettings.InitializationTimeoutSeconds)*time.Second)
		defer cancel()
		awsConfiguration, loadErr := awsconfig.LoadDefaultConfig(initializationContext, awsconfig.WithRegion(awsSettings.Region))
		if loadErr != nil {
			return nil, errors.New("worker config: load AWS workload configuration")
		}
		kmsClient := kms.NewFromConfig(awsConfiguration)
		operationTimeout := time.Duration(awsSettings.OperationTimeoutSeconds) * time.Second
		mlKey, keyErr := awskms.NewKey(initializationContext, kmsClient, awskms.KeyConfig{
			RegisteredKeyID: awsSettings.MLDSA65.RegisteredKeyID, KMSKeyARN: awsSettings.MLDSA65.KMSKeyARN,
			Algorithm: execution.SignatureMLDSA65, OperationTimeout: operationTimeout,
		})
		if keyErr != nil {
			return nil, keyErr
		}
		edKey, keyErr := awskms.NewKey(initializationContext, kmsClient, awskms.KeyConfig{
			RegisteredKeyID: awsSettings.Ed25519.RegisteredKeyID, KMSKeyARN: awsSettings.Ed25519.KMSKeyARN,
			Algorithm: execution.SignatureEd25519, OperationTimeout: operationTimeout,
		})
		if keyErr != nil {
			return nil, keyErr
		}
		signer, err = worker.NewCustodyHybridSigner(mlKey, edKey)
	case "google_cloud_kms":
		if strings.TrimSpace(config.Signing.DevelopmentKeyFile) != "" || config.Signing.AWSKMS != nil || config.Signing.GoogleCloudKMS == nil {
			return nil, errors.New("worker config: google_cloud_kms signing requires only google_cloud_kms settings")
		}
		settings := config.Signing.GoogleCloudKMS
		if settings.InitializationTimeoutSeconds < 1 || settings.InitializationTimeoutSeconds > 60 ||
			settings.OperationTimeoutSeconds < 1 || settings.OperationTimeoutSeconds > 60 ||
			!validKeyID(settings.MLDSA65.RegisteredKeyID) || !validKeyID(settings.Ed25519.RegisteredKeyID) ||
			settings.MLDSA65.RegisteredKeyID == settings.Ed25519.RegisteredKeyID ||
			settings.MLDSA65.KeyVersionName == settings.Ed25519.KeyVersionName ||
			!gcpkms.ValidKeyVersionName(settings.MLDSA65.KeyVersionName) || !gcpkms.ValidKeyVersionName(settings.Ed25519.KeyVersionName) ||
			!validGoogleCloudProtectionLevel(settings.MLDSA65.ProtectionLevel) || !validGoogleCloudProtectionLevel(settings.Ed25519.ProtectionLevel) {
			return nil, errors.New("worker config: Google Cloud KMS key-version, protection, or timeout settings are invalid")
		}
		initializationContext, cancel := context.WithTimeout(ctx, time.Duration(settings.InitializationTimeoutSeconds)*time.Second)
		defer cancel()
		kmsClient, clientErr := cloudkms.NewKeyManagementClient(initializationContext)
		if clientErr != nil {
			return nil, errors.New("worker config: initialize Google Cloud KMS workload client")
		}
		if runtime != nil {
			runtime.Add(kmsClient)
		}
		operationTimeout := time.Duration(settings.OperationTimeoutSeconds) * time.Second
		mlKey, keyErr := gcpkms.NewKey(initializationContext, kmsClient, gcpkms.KeyConfig{
			RegisteredKeyID: settings.MLDSA65.RegisteredKeyID, KeyVersionName: settings.MLDSA65.KeyVersionName,
			Algorithm: execution.SignatureMLDSA65, ProtectionLevel: settings.MLDSA65.ProtectionLevel, OperationTimeout: operationTimeout,
		})
		if keyErr != nil {
			return nil, keyErr
		}
		edKey, keyErr := gcpkms.NewKey(initializationContext, kmsClient, gcpkms.KeyConfig{
			RegisteredKeyID: settings.Ed25519.RegisteredKeyID, KeyVersionName: settings.Ed25519.KeyVersionName,
			Algorithm: execution.SignatureEd25519, ProtectionLevel: settings.Ed25519.ProtectionLevel, OperationTimeout: operationTimeout,
		})
		if keyErr != nil {
			return nil, keyErr
		}
		signer, err = worker.NewCustodyHybridSigner(mlKey, edKey)
	}
	if err != nil {
		return nil, err
	}
	scanEngine, err := engine.NewDefault(app.Version)
	if err != nil {
		return nil, err
	}
	runner, err := worker.New(worker.Config{
		RunnerID: config.Runner.ID, Version: app.Version, Mode: config.Runner.Mode,
		LeaseTTL:          time.Duration(config.Runner.LeaseTTLSeconds) * time.Second,
		HeartbeatInterval: workerHeartbeatInterval(config.Runner),
		Resources:         resources,
		Now:               time.Now, NewID: randomID, Control: control, Acquirer: acquirer, Engine: scanEngine, Signer: signer, Outbox: outbox,
	})
	if err != nil {
		return nil, err
	}
	return worker.NewSupervisor(worker.SupervisorConfig{
		Runner: runner, Observer: observer,
		PollInterval:         time.Duration(config.Runner.PollIntervalMilliseconds) * time.Millisecond,
		InitialErrorBackoff:  time.Duration(config.Runner.InitialErrorBackoffMilliseconds) * time.Millisecond,
		MaximumErrorBackoff:  time.Duration(config.Runner.MaximumErrorBackoffMilliseconds) * time.Millisecond,
		ShutdownGrace:        time.Duration(config.Runner.ShutdownGraceSeconds) * time.Second,
		ShutdownAbortWait:    time.Duration(config.Runner.ShutdownAbortWaitSeconds) * time.Second,
		MaxConsecutiveErrors: config.Runner.MaxConsecutiveErrors,
		Jitter:               secureJitter,
	})
}

func buildWorkerCredentialBroker(ctx context.Context, schemaVersion string,
	config *githubRepositorySourceConfig) (worker.RepositoryCredentialSource, error) {
	if config == nil {
		return nil, errors.New("worker config: GitHub credential broker configuration is required")
	}
	if schemaVersion == workerConfigSchemaV1 {
		if config.CredentialBroker != nil || config.CredentialBrokerTimeoutSeconds < 1 ||
			config.CredentialBrokerTimeoutSeconds > 60 {
			return nil, errors.New("worker config: schema 1 requires only the bounded Unix credential broker fields")
		}
		peerPolicy, err := credentialBrokerPeerPolicy(config.CredentialBrokerPeerIdentity)
		if err != nil {
			return nil, err
		}
		return worker.NewUnixCredentialBroker(worker.UnixCredentialBrokerConfig{
			SocketPath: config.CredentialBrokerSocket,
			Timeout:    time.Duration(config.CredentialBrokerTimeoutSeconds) * time.Second,
			PeerPolicy: peerPolicy,
		})
	}
	if schemaVersion != workerConfigSchemaV2 || config.CredentialBroker == nil ||
		strings.TrimSpace(config.CredentialBrokerSocket) != "" || config.CredentialBrokerTimeoutSeconds != 0 ||
		config.CredentialBrokerPeerIdentity.Adapter != "" || config.CredentialBrokerPeerIdentity.ExpectedUID != nil ||
		config.CredentialBrokerPeerIdentity.ExpectedGID != nil {
		return nil, errors.New("worker config: schema 2 requires only one explicit credential_broker adapter")
	}
	broker := config.CredentialBroker
	if broker.TimeoutSeconds < 1 || broker.TimeoutSeconds > 60 {
		return nil, errors.New("worker config: credential broker timeout is outside reviewed bounds")
	}
	switch broker.Adapter {
	case credentialBrokerAdapterUnixPeerV1:
		if broker.Unix == nil || broker.MTLS != nil {
			return nil, errors.New("worker config: Unix credential broker requires only unix settings")
		}
		peerPolicy, err := credentialBrokerPeerPolicy(broker.Unix.PeerIdentity)
		if err != nil {
			return nil, err
		}
		return worker.NewUnixCredentialBroker(worker.UnixCredentialBrokerConfig{SocketPath: broker.Unix.SocketPath,
			Timeout: time.Duration(broker.TimeoutSeconds) * time.Second, PeerPolicy: peerPolicy})
	case credentialBrokerAdapterMutualTLSHTTPV1:
		if broker.MTLS == nil || broker.MTLS.TLS == nil || broker.Unix != nil {
			return nil, errors.New("worker config: mTLS credential broker requires only mtls settings")
		}
		lifecycle, err := clientLifecycleConfig(broker.MTLS.TLS)
		if err != nil {
			return nil, err
		}
		manager, err := transporttls.NewClientLifecycle(ctx, transporttls.FileClientSource{
			CertificateFile: broker.MTLS.TLS.CertificateFile, PrivateKeyFile: broker.MTLS.TLS.PrivateKeyFile,
			ServerCAFile: broker.MTLS.TLS.ServerCAFile, ServerName: broker.MTLS.TLS.ServerName,
		}, broker.MTLS.TLS.ExpectedSPIFFEID, lifecycle)
		if err != nil {
			return nil, err
		}
		transport, err := transporttls.NewSPIFFELifecycleHTTPTransport(manager, broker.MTLS.ExpectedServerSPIFFEID)
		if err != nil {
			return nil, err
		}
		return worker.NewHTTPWorkerCredentialBroker(worker.HTTPWorkerCredentialBrokerConfig{
			BaseURL: broker.MTLS.BaseURL, Client: &http.Client{Transport: transport,
				Timeout: time.Duration(broker.TimeoutSeconds) * time.Second}, Now: time.Now,
		})
	default:
		return nil, errors.New("worker config: credential broker adapter must be unix_peer_credentials_v1 or mtls_http_v1")
	}
}

func validGoogleCloudProtectionLevel(value string) bool {
	return value == "SOFTWARE" || value == "HSM" || value == "HSM_SINGLE_TENANT"
}

type runtimeResources struct {
	closers []io.Closer
}

func (resources *runtimeResources) Add(closer io.Closer) {
	if resources != nil && closer != nil {
		resources.closers = append(resources.closers, closer)
	}
}

func (resources *runtimeResources) Close() {
	if resources == nil {
		return
	}
	for index := len(resources.closers) - 1; index >= 0; index-- {
		_ = resources.closers[index].Close()
	}
	resources.closers = nil
}

func validAWSRegion(value string) bool {
	if value != strings.TrimSpace(value) || len(value) < 3 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func kmsKeyARNMatchesRegion(value, region string) bool {
	parsed, err := arn.Parse(value)
	return err == nil && parsed.Service == "kms" && parsed.Region == region && parsed.AccountID != "" &&
		strings.HasPrefix(parsed.Resource, "key/") && len(strings.TrimPrefix(parsed.Resource, "key/")) > 0
}

func credentialBrokerPeerPolicy(config peerIdentityConfig) (peeridentity.UnixPeerPolicy, error) {
	if config.Adapter != peeridentity.AdapterUnixPeerCredentialsV1 || config.ExpectedUID == nil || config.ExpectedGID == nil {
		return peeridentity.UnixPeerPolicy{}, errors.New("worker config: credential broker peer identity requires unix_peer_credentials_v1 plus explicit expected_uid and expected_gid")
	}
	return peeridentity.UnixPeerPolicy{ExpectedUID: *config.ExpectedUID, ExpectedGID: *config.ExpectedGID}, nil
}

func clientLifecycleConfig(config *clientTLSFileConfig) (transporttls.LifecycleConfig, error) {
	if config == nil {
		return transporttls.LifecycleConfig{}, errors.New("worker config: mTLS lifecycle configuration is required")
	}
	reload := config.ReloadIntervalSeconds
	if reload == 0 {
		reload = 30
	}
	refresh := config.RefreshBeforeSeconds
	if refresh == 0 {
		refresh = 300
	}
	staleness := config.MaxStalenessSeconds
	if staleness == 0 {
		staleness = 120
	}
	if reload < 1 || reload > 3600 || refresh < 1 || refresh > 86400 || staleness < 1 || staleness > 86400 {
		return transporttls.LifecycleConfig{}, errors.New("worker config: mTLS lifecycle bounds are invalid")
	}
	return transporttls.LifecycleConfig{ReloadInterval: time.Duration(reload) * time.Second,
		RefreshBefore: time.Duration(refresh) * time.Second, MaxStaleness: time.Duration(staleness) * time.Second, Now: time.Now}, nil
}

func workerHeartbeatInterval(config runnerFileConfig) time.Duration {
	if config.HeartbeatIntervalSeconds > 0 {
		return time.Duration(config.HeartbeatIntervalSeconds) * time.Second
	}
	return time.Duration(config.LeaseTTLSeconds) * time.Second / 3
}

func randomID() (string, error) {
	value := make([]byte, 16)
	if _, err := io.ReadFull(cryptorand.Reader, value); err != nil {
		return "", errors.New("worker runtime: generate identifier")
	}
	return "run-" + hex.EncodeToString(value), nil
}

func secureJitter(base time.Duration) time.Duration {
	if base <= 0 {
		return base
	}
	span := int64(base / 2)
	if span < 1 {
		return base
	}
	value, err := cryptorand.Int(cryptorand.Reader, big.NewInt(span+1))
	if err != nil {
		return base
	}
	return base*3/4 + time.Duration(value.Int64())
}

type jsonObserver struct {
	mutex   sync.Mutex
	encoder *json.Encoder
}

type jsonLifecycleEvent struct {
	Timestamp          time.Time                    `json:"timestamp"`
	Level              string                       `json:"level"`
	Event              string                       `json:"event"`
	JobID              string                       `json:"job_id,omitempty"`
	AcceptanceStatus   execution.AcceptanceStatus   `json:"acceptance_status,omitempty"`
	Retried            bool                         `json:"retried,omitempty"`
	ConsecutiveErrors  int                          `json:"consecutive_errors,omitempty"`
	NextDelayMS        int64                        `json:"next_delay_ms,omitempty"`
	FailureDisposition execution.FailureDisposition `json:"failure_disposition,omitempty"`
	FailureCode        execution.FailureCode        `json:"failure_code,omitempty"`
}

func newJSONObserver(output io.Writer) worker.LifecycleObserver {
	return &jsonObserver{encoder: json.NewEncoder(output)}
}

func (observer *jsonObserver) Observe(event worker.LifecycleEvent) {
	level := "info"
	if event.Code == "cycle_failed" || event.Code == "failure_limit_reached" || event.Code == "shutdown_timeout" {
		level = "error"
	}
	record := jsonLifecycleEvent{Timestamp: time.Now().UTC(), Level: level, Event: event.Code,
		JobID: event.JobID, AcceptanceStatus: event.AcceptanceStatus, Retried: event.Retried,
		ConsecutiveErrors: event.ConsecutiveErrors, NextDelayMS: event.NextDelay.Milliseconds(),
		FailureDisposition: event.FailureDisposition, FailureCode: event.FailureCode}
	observer.mutex.Lock()
	defer observer.mutex.Unlock()
	_ = observer.encoder.Encode(record)
}
