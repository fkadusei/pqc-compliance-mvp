//go:build !windows

package worker

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/peeridentity"
	"github.com/example/pqcscan/internal/providerauth"
)

func TestUnixCredentialBrokerRequestsOnlyGovernedReadScope(t *testing.T) {
	temporaryRoot := os.TempDir()
	if runtime.GOOS == "darwin" {
		temporaryRoot = "/private/tmp"
	}
	directory, err := os.MkdirTemp(temporaryRoot, "pqc-broker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "broker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	token := "ghs_app.jwt-new-format_secret-value"
	credentialID := "credential-" + strings.Repeat("a", 96)
	expiresAt := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected broker request: method=%s path=%s headers=%v", request.Method, request.URL.Path, request.Header)
		}
		if request.URL.Path == "/v1/repository-credential-cleanups" {
			var cleanup providerauth.RepositoryCredentialCleanupRequest
			decoder := json.NewDecoder(request.Body)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&cleanup); err != nil || cleanup.CredentialID != credentialID || cleanup.AccessToken != token {
				t.Errorf("cleanup=%+v error=%v", cleanup, err)
			}
			writer.WriteHeader(http.StatusNoContent)
			return
		}
		if request.URL.Path != "/v1/repository-credentials" {
			t.Errorf("unexpected broker path %q", request.URL.Path)
		}
		var scope RepositoryCredentialRequest
		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&scope); err != nil {
			t.Error(err)
		}
		want := validRepositoryCredentialRequest()
		if scope != want {
			t.Errorf("credential scope=%+v want=%+v", scope, want)
		}
		writer.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(writer).Encode(ShortLivedCredential{AccessToken: token, ExpiresAt: expiresAt, CredentialID: credentialID})
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	broker, err := NewUnixCredentialBroker(testUnixCredentialBrokerConfig(socket))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := broker.Credential(t.Context(), validRepositoryCredentialRequest())
	if err != nil || credential.AccessToken != token || !credential.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("credential=%+v error=%v", credential, err)
	}
	if err := broker.ConfirmCredentialCleanup(t.Context(), credential); err != nil {
		t.Fatal(err)
	}
}

func TestUnixCredentialBrokerRejectsPublicOrNonSocketPaths(t *testing.T) {
	public := filepath.Join(t.TempDir(), "public")
	if err := os.Mkdir(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUnixCredentialBroker(testUnixCredentialBrokerConfig(filepath.Join(public, "missing.sock"))); err == nil {
		t.Fatal("missing public broker socket accepted")
	}
	private := t.TempDir()
	if err := os.Chmod(private, 0o700); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(private, "broker.sock")
	if err := os.WriteFile(regular, []byte(strings.Repeat("secret", 4)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUnixCredentialBroker(testUnixCredentialBrokerConfig(regular)); err == nil {
		t.Fatal("regular credential file accepted as a broker socket")
	}
}

func TestUnixCredentialBrokerRejectsSubstitutedBrokerIdentity(t *testing.T) {
	temporaryRoot := os.TempDir()
	if runtime.GOOS == "darwin" {
		temporaryRoot = "/private/tmp"
	}
	directory, err := os.MkdirTemp(temporaryRoot, "pqc-substituted-broker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "broker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached substituted broker handler")
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	config := testUnixCredentialBrokerConfig(socket)
	config.PeerPolicy.ExpectedUID++
	broker, err := NewUnixCredentialBroker(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broker.Credential(t.Context(), validRepositoryCredentialRequest()); err == nil || !strings.Contains(err.Error(), "request failed") {
		t.Fatalf("substituted broker identity error=%v", err)
	}
}

func TestUnixCredentialBrokerRejectsUntrustedResponses(t *testing.T) {
	temporaryRoot := os.TempDir()
	if runtime.GOOS == "darwin" {
		temporaryRoot = "/private/tmp"
	}
	directory, err := os.MkdirTemp(temporaryRoot, "pqc-broker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "broker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	mode := ""
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		switch mode {
		case "status":
			writer.WriteHeader(http.StatusForbidden)
		case "media":
			writer.Header().Set("Content-Type", "text/plain")
			_, _ = writer.Write([]byte("not JSON"))
		case "unknown":
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{"access_token":"ghs_valid-length-token","expires_at":"2030-01-01T00:00:00Z","private_key":"forbidden"}`))
		case "trailing":
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(`{} {}`))
		case "oversize":
			writer.Header().Set("Content-Type", "application/json")
			_, _ = writer.Write([]byte(strings.Repeat("x", int(maxCredentialBrokerResponseBytes)+1)))
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	broker, err := NewUnixCredentialBroker(testUnixCredentialBrokerConfig(socket))
	if err != nil {
		t.Fatal(err)
	}
	scope := validRepositoryCredentialRequest()
	for _, testMode := range []string{"status", "media", "unknown", "trailing", "oversize"} {
		t.Run(testMode, func(t *testing.T) {
			mode = testMode
			if _, err := broker.Credential(t.Context(), scope); err == nil {
				t.Fatal("untrusted credential broker response accepted")
			}
		})
	}
}

func testUnixCredentialBrokerConfig(socket string) UnixCredentialBrokerConfig {
	return UnixCredentialBrokerConfig{
		SocketPath: socket,
		Timeout:    2 * time.Second,
		PeerPolicy: peeridentity.UnixPeerPolicy{ExpectedUID: uint32(os.Geteuid()), ExpectedGID: uint32(os.Getegid())},
	}
}
