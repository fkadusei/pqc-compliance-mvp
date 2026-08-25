package main

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/providerauth"
	"github.com/example/pqcscan/internal/transporttls"
)

const (
	maxRequestBytes = 16 << 10
	tokenFileName   = "control.token"
	keyFileName     = "github-app.pem"
	readyFileName   = "broker-material.ready"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "released worker pair helper failed: %s\n", safeFailureCode(err))
		os.Exit(1)
	}
}

func safeFailureCode(err error) string {
	if err == nil {
		return "none"
	}
	switch err.Error() {
	case "probe broker: exact HTTPS origin required":
		return "probe_origin_invalid"
	case "probe broker: client identity unavailable":
		return "probe_client_identity_unavailable"
	case "probe broker: transport unavailable":
		return "probe_transport_unavailable"
	case "probe broker: invalid governed scope":
		return "probe_scope_invalid"
	case "probe broker: request failed":
		return "probe_request_failed"
	case "probe broker: unexpected closed status":
		return "probe_status_unexpected"
	default:
		return "operation_failed"
	}
}

func run(args []string, output, errorOutput io.Writer) error {
	if len(args) == 0 {
		return errors.New("missing command")
	}
	switch args[0] {
	case "prepare-broker":
		flags := flag.NewFlagSet("prepare-broker", flag.ContinueOnError)
		flags.SetOutput(errorOutput)
		directory := flags.String("directory", "", "private memory-backed output directory")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || strings.TrimSpace(*directory) == "" {
			return errors.New("invalid prepare-broker arguments")
		}
		if err := prepareBroker(*directory); err != nil {
			return err
		}
		fmt.Fprintln(output, "broker_evaluation_material_ready")
		return nil
	case "serve-worker-control":
		flags := flag.NewFlagSet("serve-worker-control", flag.ContinueOnError)
		flags.SetOutput(errorOutput)
		listen := flags.String("listen", "", "explicit loopback listen address")
		tokenFile := flags.String("token-file", "", "private bearer-token file")
		stateDirectory := flags.String("state-directory", "", "private state directory")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.New("invalid serve-worker-control arguments")
		}
		return serveWorkerControl(*listen, *tokenFile, *stateDirectory, output)
	case "serve-broker-denials":
		flags := flag.NewFlagSet("serve-broker-denials", flag.ContinueOnError)
		flags.SetOutput(errorOutput)
		controlListen := flags.String("control-listen", "", "explicit loopback control-plane listen address")
		providerListen := flags.String("provider-listen", "", "explicit loopback provider listen address")
		tokenFile := flags.String("token-file", "", "private bearer-token file")
		stateDirectory := flags.String("state-directory", "", "private state directory")
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return errors.New("invalid serve-broker-denials arguments")
		}
		return serveBrokerDenials(*controlListen, *providerListen, *tokenFile, *stateDirectory, output)
	case "probe-broker":
		return probeBroker(args[1:], output, errorOutput)
	default:
		return errors.New("unknown command")
	}
}

func prepareBroker(directory string) error {
	absolute, err := filepath.Abs(strings.TrimSpace(directory))
	if err != nil || absolute == string(filepath.Separator) {
		return errors.New("prepare broker: invalid directory")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o007 != 0 {
		return errors.New("prepare broker: private memory directory required")
	}
	for _, name := range []string{tokenFileName, keyFileName, readyFileName} {
		if _, err := os.Lstat(filepath.Join(absolute, name)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("prepare broker: refusing existing material")
		}
	}
	tokenBytes := make([]byte, 32)
	defer zero(tokenBytes)
	if _, err := io.ReadFull(cryptorand.Reader, tokenBytes); err != nil {
		return errors.New("prepare broker: token generation failed")
	}
	token := []byte(base64.RawURLEncoding.EncodeToString(tokenBytes) + "\n")
	defer zero(token)
	key, err := rsa.GenerateKey(cryptorand.Reader, 2048)
	if err != nil || key.Validate() != nil {
		return errors.New("prepare broker: RSA generation failed")
	}
	keyBody := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if len(keyBody) == 0 {
		return errors.New("prepare broker: RSA encoding failed")
	}
	defer zero(keyBody)
	if err := writeNewPrivate(filepath.Join(absolute, tokenFileName), token); err != nil {
		return err
	}
	if err := writeNewPrivate(filepath.Join(absolute, keyFileName), keyBody); err != nil {
		_ = os.Remove(filepath.Join(absolute, tokenFileName))
		return err
	}
	if err := writeNewPrivate(filepath.Join(absolute, readyFileName), []byte("ready\n")); err != nil {
		_ = os.Remove(filepath.Join(absolute, tokenFileName))
		_ = os.Remove(filepath.Join(absolute, keyFileName))
		return err
	}
	return nil
}

func writeNewPrivate(path string, body []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("prepare broker: create private file")
	}
	if _, err := file.Write(body); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return errors.New("prepare broker: write private file")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return errors.New("prepare broker: sync private file")
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return errors.New("prepare broker: close private file")
	}
	return nil
}

func serveWorkerControl(listenAddress, tokenPath, stateDirectory string, output io.Writer) error {
	token, err := readPrivateToken(tokenPath)
	if err != nil {
		return err
	}
	var leaseRequests atomic.Int64
	if err := writeCount(stateDirectory, "worker-lease-count", 0); err != nil {
		return err
	}
	handler := workerControlHandler(token, &leaseRequests, stateDirectory)
	listener, err := loopbackListener(listenAddress)
	if err != nil {
		return err
	}
	fmt.Fprintln(output, "worker_control_denial_ready")
	return serveUntilSignal(listener, handler)
}

func workerControlHandler(token string, count *atomic.Int64, stateDirectory string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fixedHeaders(writer)
		if request.Method != http.MethodPost || request.URL.Path != "/v1/runner/leases" || request.URL.RawQuery != "" ||
			request.Header.Get("Authorization") != "Bearer "+token || request.Header.Get("Accept") != "application/json" ||
			!jsonMediaType(request.Header.Get("Content-Type")) {
			http.Error(writer, "not authorized", http.StatusForbidden)
			return
		}
		body, err := readBounded(request.Body)
		if err != nil || !validLeaseRequest(body) {
			http.Error(writer, "invalid request", http.StatusBadRequest)
			return
		}
		value := count.Add(1)
		if writeCount(stateDirectory, "worker-lease-count", value) != nil {
			http.Error(writer, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	})
}

func validLeaseRequest(body []byte) bool {
	var request struct {
		RunnerVersion    string                      `json:"runner_version"`
		ExecutionMode    string                      `json:"execution_mode"`
		SignatureProfile string                      `json:"signature_profile"`
		Signers          []execution.SignatureKeyRef `json:"signers"`
		TTLSeconds       int64                       `json:"ttl_seconds"`
	}
	if decodeStrict(body, &request) != nil || request.RunnerVersion != "0.40.0" || request.ExecutionMode != "managed" ||
		request.SignatureProfile != execution.HybridSignatureProfile || len(request.Signers) != 2 ||
		request.Signers[0].Algorithm != execution.SignatureMLDSA65 || request.Signers[1].Algorithm != execution.SignatureEd25519 ||
		request.TTLSeconds < 30 || request.TTLSeconds > 900 {
		return false
	}
	return true
}

func serveBrokerDenials(controlAddress, providerAddress, tokenPath, stateDirectory string, output io.Writer) error {
	token, err := readPrivateToken(tokenPath)
	if err != nil {
		return err
	}
	controlListener, err := loopbackListener(controlAddress)
	if err != nil {
		return err
	}
	providerListener, err := loopbackListener(providerAddress)
	if err != nil {
		_ = controlListener.Close()
		return err
	}
	var authorizations, providerRequests atomic.Int64
	if err := writeCount(stateDirectory, "broker-authorization-count", 0); err != nil {
		return err
	}
	if err := writeCount(stateDirectory, "provider-request-count", 0); err != nil {
		return err
	}
	control := brokerControlHandler(token, &authorizations, stateDirectory)
	provider := providerDenialHandler(&providerRequests, stateDirectory)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	controlServer := hardenedServer(control)
	providerServer := hardenedServer(provider)
	errorsChannel := make(chan error, 2)
	go func() { errorsChannel <- controlServer.Serve(controlListener) }()
	go func() { errorsChannel <- providerServer.Serve(providerListener) }()
	fmt.Fprintln(output, "broker_denial_dependencies_ready")
	select {
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = controlServer.Shutdown(shutdownContext)
		_ = providerServer.Shutdown(shutdownContext)
		return nil
	case err := <-errorsChannel:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("broker denial dependency failed")
	}
}

func brokerControlHandler(token string, count *atomic.Int64, stateDirectory string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fixedHeaders(writer)
		if request.Method != http.MethodPost || request.URL.Path != "/v1/credential-broker/repository-authorizations" ||
			request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer "+token ||
			request.Header.Get("Accept") != "application/json" || !jsonMediaType(request.Header.Get("Content-Type")) {
			http.Error(writer, "not authorized", http.StatusForbidden)
			return
		}
		body, err := readBounded(request.Body)
		var scope providerauth.RepositoryCredentialRequest
		if err != nil || decodeStrict(body, &scope) != nil || providerauth.ValidateRequest(scope) != nil {
			http.Error(writer, "invalid request", http.StatusBadRequest)
			return
		}
		value := count.Add(1)
		if writeCount(stateDirectory, "broker-authorization-count", value) != nil {
			http.Error(writer, "unavailable", http.StatusServiceUnavailable)
			return
		}
		http.Error(writer, "not authorized", http.StatusForbidden)
	})
}

func providerDenialHandler(count *atomic.Int64, stateDirectory string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		fixedHeaders(writer)
		value := count.Add(1)
		_ = writeCount(stateDirectory, "provider-request-count", value)
		http.Error(writer, "provider unavailable", http.StatusServiceUnavailable)
	})
}

func probeBroker(args []string, output, errorOutput io.Writer) error {
	flags := flag.NewFlagSet("probe-broker", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	baseURL := flags.String("base-url", "", "broker HTTPS origin")
	serverName := flags.String("server-name", "", "broker DNS name")
	expectedClientSPIFFE := flags.String("expected-client-spiffe", "", "exact client SPIFFE identity")
	expectedServerSPIFFE := flags.String("expected-server-spiffe", "", "exact broker SPIFFE identity")
	certificateFile := flags.String("certificate-file", "", "client certificate")
	privateKeyFile := flags.String("private-key-file", "", "client private key")
	caFile := flags.String("ca-file", "", "broker CA")
	organization := flags.String("organization", "", "request organization")
	runner := flags.String("runner", "", "request runner")
	expectedStatus := flags.Int("expected-status", 0, "exact expected HTTP status")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *expectedStatus < 400 || *expectedStatus > 599 {
		return errors.New("invalid probe-broker arguments")
	}
	parsed, err := url.Parse(*baseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("probe broker: exact HTTPS origin required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	manager, err := transporttls.NewClientLifecycle(ctx, transporttls.FileClientSource{
		CertificateFile: *certificateFile, PrivateKeyFile: *privateKeyFile, ServerCAFile: *caFile, ServerName: *serverName,
	}, *expectedClientSPIFFE, transporttls.LifecycleConfig{ReloadInterval: time.Second, RefreshBefore: time.Minute, MaxStaleness: time.Minute})
	if err != nil {
		return errors.New("probe broker: client identity unavailable")
	}
	transport, err := transporttls.NewSPIFFELifecycleHTTPTransport(manager, *expectedServerSPIFFE)
	if err != nil {
		return errors.New("probe broker: transport unavailable")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	scope := providerauth.RepositoryCredentialRequest{SchemaVersion: providerauth.RepositoryCredentialRequestSchemaVersion,
		Provider: providerauth.ProviderGitHub, IntegrationID: "github-001", RepositoryID: "acme/payments",
		Permission: providerauth.PermissionReadRepositoryContents,
		Authority: providerauth.RepositoryAuthority{OrganizationID: *organization, RunnerID: *runner, JobID: "job-001",
			LeaseID: "lease-001", LeaseAttempt: 1, CommitSHA: "0123456789abcdef0123456789abcdef01234567",
			AcquisitionGrant: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"}}
	if providerauth.ValidateRequest(scope) != nil {
		return errors.New("probe broker: invalid governed scope")
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return errors.New("probe broker: encode request")
	}
	endpoint := *parsed
	endpoint.Path = "/v1/repository-credentials"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("probe broker: create request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return errors.New("probe broker: request failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	if response.StatusCode != *expectedStatus {
		return errors.New("probe broker: unexpected closed status")
	}
	fmt.Fprintf(output, "broker_probe_status_%d\n", response.StatusCode)
	return nil
}

func loopbackListener(address string) (net.Listener, error) {
	listener, err := net.Listen("tcp4", strings.TrimSpace(address))
	if err != nil {
		return nil, errors.New("helper listener unavailable")
	}
	tcp, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		_ = listener.Close()
		return nil, errors.New("helper requires loopback listener")
	}
	return listener, nil
}

func serveUntilSignal(listener net.Listener, handler http.Handler) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	server := hardenedServer(handler)
	errorsChannel := make(chan error, 1)
	go func() { errorsChannel <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownContext)
		return nil
	case err := <-errorsChannel:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return errors.New("helper server failed")
	}
}

func hardenedServer(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 3 * time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 8192}
}

func readPrivateToken(path string) (string, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return "", errors.New("helper token unavailable")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || info.Size() < 32 || info.Size() > 4096 {
		return "", errors.New("helper token unavailable")
	}
	body, err := os.ReadFile(absolute)
	if err != nil {
		return "", errors.New("helper token unavailable")
	}
	defer zero(body)
	token := strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r")
	if len(token) < 32 || len(token) > 4096 || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("helper token unavailable")
	}
	return token, nil
}

func readBounded(body io.ReadCloser) ([]byte, error) {
	defer body.Close()
	encoded, err := io.ReadAll(io.LimitReader(body, maxRequestBytes+1))
	if err != nil || len(encoded) > maxRequestBytes {
		return nil, errors.New("invalid request")
	}
	return encoded, nil
}

func decodeStrict(encoded []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func jsonMediaType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}

func fixedHeaders(writer http.ResponseWriter) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeCount(directory, name string, value int64) error {
	absolute, err := filepath.Abs(strings.TrimSpace(directory))
	if err != nil || absolute == string(filepath.Separator) {
		return errors.New("helper state unavailable")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o007 != 0 {
		return errors.New("helper state unavailable")
	}
	temporary := filepath.Join(absolute, "."+name+".tmp")
	final := filepath.Join(absolute, name)
	if err := os.WriteFile(temporary, []byte(strconv.FormatInt(value, 10)+"\n"), 0o600); err != nil {
		return errors.New("helper state unavailable")
	}
	if err := os.Rename(temporary, final); err != nil {
		_ = os.Remove(temporary)
		return errors.New("helper state unavailable")
	}
	return nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
