package main

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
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

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/controller"
	"github.com/example/pqcscan/internal/identitycheck"
	"github.com/example/pqcscan/internal/transporttls"
)

const maxControllerConfigBytes int64 = 1 << 20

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
	if len(args) > 0 && args[0] == "identity-check" {
		return identitycheck.Client(ctx, args[1:], output, errorOutput)
	}
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: pqcscan-controller run --config FILE | pqcscan-controller identity-check [OPTIONS] | pqcscan-controller version")
	}
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	configPath := flags.String("config", "", "controller configuration file")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*configPath) == "" {
		return errors.New("usage: pqcscan-controller run --config FILE")
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	monitor := newControllerMonitor()
	supervisor, err := buildSupervisor(ctx, config, observerGroup{newJSONObserver(output), monitor})
	if err != nil {
		return err
	}
	return runControllerServices(ctx, supervisor, config.Health, monitor)
}

type fileConfig struct {
	SchemaVersion string                 `json:"schema_version"`
	ControlPlane  controlPlaneFileConfig `json:"control_plane"`
	Controller    controllerFileConfig   `json:"controller"`
	Health        healthFileConfig       `json:"health"`
}

type controlPlaneFileConfig struct {
	BaseURL                string               `json:"base_url"`
	ExpectedOrganizationID string               `json:"expected_organization_id"`
	AllowPlaintextLoopback bool                 `json:"allow_plaintext_loopback"`
	Authentication         string               `json:"authentication"`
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

type controllerFileConfig struct {
	PollIntervalMilliseconds        int `json:"poll_interval_milliseconds"`
	InitialErrorBackoffMilliseconds int `json:"initial_error_backoff_milliseconds"`
	MaximumErrorBackoffMilliseconds int `json:"maximum_error_backoff_milliseconds"`
	ShutdownGraceSeconds            int `json:"shutdown_grace_seconds"`
	ShutdownAbortWaitSeconds        int `json:"shutdown_abort_wait_seconds"`
	MaxConsecutiveErrors            int `json:"max_consecutive_errors"`
}

type healthFileConfig struct {
	ListenAddress    string `json:"listen_address"`
	AllowNonLoopback bool   `json:"allow_non_loopback"`
}

func loadConfig(path string) (fileConfig, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return fileConfig{}, errors.New("discovery controller config: resolve path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 ||
		info.Size() < 1 || info.Size() > maxControllerConfigBytes {
		return fileConfig{}, errors.New("discovery controller config: file must be bounded, regular, non-symlink, and not group/other writable")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return fileConfig{}, errors.New("discovery controller config: open file")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxControllerConfigBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxControllerConfigBytes ||
		!os.SameFile(info, after) || info.Size() != after.Size() || !after.Mode().IsRegular() ||
		after.Mode().Perm()&0o022 != 0 || after.Size() < 1 || after.Size() > maxControllerConfigBytes {
		return fileConfig{}, errors.New("discovery controller config: file changed during validation")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var config fileConfig
	if err := decoder.Decode(&config); err != nil {
		return fileConfig{}, errors.New("discovery controller config: invalid JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || config.SchemaVersion != "1.0.0" {
		return fileConfig{}, errors.New("discovery controller config: unsupported or trailing configuration")
	}
	return config, nil
}

func buildSupervisor(ctx context.Context, config fileConfig, observer controller.LifecycleObserver) (*controller.Supervisor, error) {
	if config.ControlPlane.RequestTimeoutSeconds < 1 || config.ControlPlane.RequestTimeoutSeconds > 120 {
		return nil, errors.New("discovery controller config: request timeout is outside reviewed bounds")
	}
	client := &http.Client{Timeout: time.Duration(config.ControlPlane.RequestTimeoutSeconds) * time.Second}
	var tokenSource controller.TokenSource
	switch config.ControlPlane.Authentication {
	case controller.HTTPAuthenticationDevelopmentBearer:
		if config.ControlPlane.TLS != nil || strings.TrimSpace(config.ControlPlane.TokenFile) == "" {
			return nil, errors.New("discovery controller config: development_bearer requires only token_file")
		}
		var err error
		tokenSource, err = controller.NewFileTokenSource(config.ControlPlane.TokenFile)
		if err != nil {
			return nil, err
		}
	case controller.HTTPAuthenticationMTLS:
		if config.ControlPlane.TLS == nil || strings.TrimSpace(config.ControlPlane.TokenFile) != "" {
			return nil, errors.New("discovery controller config: mtls requires TLS settings and forbids token_file")
		}
		lifecycle, err := clientLifecycleConfig(config.ControlPlane.TLS)
		if err != nil {
			return nil, err
		}
		manager, err := transporttls.NewClientLifecycle(ctx, transporttls.FileClientSource{CertificateFile: config.ControlPlane.TLS.CertificateFile,
			PrivateKeyFile: config.ControlPlane.TLS.PrivateKeyFile, ServerCAFile: config.ControlPlane.TLS.ServerCAFile,
			ServerName: config.ControlPlane.TLS.ServerName}, config.ControlPlane.TLS.ExpectedSPIFFEID, lifecycle)
		if err != nil {
			return nil, err
		}
		transport, err := transporttls.NewLifecycleHTTPTransport(manager)
		if err != nil {
			return nil, err
		}
		client.Transport = transport
	default:
		return nil, errors.New("discovery controller config: authentication must be development_bearer or mtls")
	}
	control, err := controller.NewHTTPControlPlane(controller.HTTPControlPlaneConfig{BaseURL: config.ControlPlane.BaseURL,
		ExpectedOrganizationID: config.ControlPlane.ExpectedOrganizationID, Client: client, Authentication: config.ControlPlane.Authentication,
		TokenSource: tokenSource, AllowPlaintextLoopback: config.ControlPlane.AllowPlaintextLoopback,
		MaxResponseBytes: config.ControlPlane.MaxResponseBytes})
	if err != nil {
		return nil, err
	}
	return controller.NewSupervisor(controller.SupervisorConfig{Reconciler: control, Observer: observer,
		PollInterval:         time.Duration(config.Controller.PollIntervalMilliseconds) * time.Millisecond,
		InitialErrorBackoff:  time.Duration(config.Controller.InitialErrorBackoffMilliseconds) * time.Millisecond,
		MaximumErrorBackoff:  time.Duration(config.Controller.MaximumErrorBackoffMilliseconds) * time.Millisecond,
		ShutdownGrace:        time.Duration(config.Controller.ShutdownGraceSeconds) * time.Second,
		ShutdownAbortWait:    time.Duration(config.Controller.ShutdownAbortWaitSeconds) * time.Second,
		MaxConsecutiveErrors: config.Controller.MaxConsecutiveErrors, Jitter: secureJitter})
}

func clientLifecycleConfig(config *clientTLSFileConfig) (transporttls.LifecycleConfig, error) {
	if config == nil {
		return transporttls.LifecycleConfig{}, errors.New("discovery controller config: mTLS lifecycle is required")
	}
	reload, refresh, stale := config.ReloadIntervalSeconds, config.RefreshBeforeSeconds, config.MaxStalenessSeconds
	if reload == 0 {
		reload = 30
	}
	if refresh == 0 {
		refresh = 300
	}
	if stale == 0 {
		stale = 120
	}
	if reload < 1 || reload > 3600 || refresh < 1 || refresh > 86400 || stale < 1 || stale > 86400 {
		return transporttls.LifecycleConfig{}, errors.New("discovery controller config: mTLS lifecycle bounds are invalid")
	}
	return transporttls.LifecycleConfig{ReloadInterval: time.Duration(reload) * time.Second,
		RefreshBefore: time.Duration(refresh) * time.Second, MaxStaleness: time.Duration(stale) * time.Second, Now: time.Now}, nil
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

type observerGroup []controller.LifecycleObserver

func (group observerGroup) Observe(event controller.LifecycleEvent) {
	for _, observer := range group {
		observer.Observe(event)
	}
}

type jsonObserver struct {
	mutex   sync.Mutex
	encoder *json.Encoder
}

func newJSONObserver(output io.Writer) controller.LifecycleObserver {
	return &jsonObserver{encoder: json.NewEncoder(output)}
}
func (observer *jsonObserver) Observe(event controller.LifecycleEvent) {
	level := "info"
	if event.Code == "cycle_failed" || event.Code == "failure_limit_reached" || event.Code == "shutdown_timeout" {
		level = "error"
	}
	record := struct {
		Timestamp         time.Time `json:"timestamp"`
		Level             string    `json:"level"`
		Event             string    `json:"event"`
		State             string    `json:"state,omitempty"`
		ConsecutiveErrors int       `json:"consecutive_errors,omitempty"`
		NextDelayMS       int64     `json:"next_delay_ms,omitempty"`
	}{
		Timestamp: time.Now().UTC(), Level: level, Event: event.Code, State: event.State,
		ConsecutiveErrors: event.ConsecutiveErrors, NextDelayMS: event.NextDelay.Milliseconds()}
	observer.mutex.Lock()
	defer observer.mutex.Unlock()
	_ = observer.encoder.Encode(record)
}
