package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/peeridentity"
	"github.com/example/pqcscan/internal/providerauth"
)

const maxCredentialBrokerResponseBytes int64 = 16 << 10

// UnixCredentialBroker resolves provider credentials through a private local
// sidecar socket. The worker never reads a GitHub App private key or stores an
// installation token on disk.
type UnixCredentialBroker struct {
	client *http.Client
}

type UnixCredentialBrokerConfig struct {
	SocketPath string
	Timeout    time.Duration
	PeerPolicy peeridentity.UnixPeerPolicy
}

func NewUnixCredentialBroker(config UnixCredentialBrokerConfig) (*UnixCredentialBroker, error) {
	if config.Timeout < time.Second || config.Timeout > time.Minute {
		return nil, errors.New("worker credential broker: timeout must be between 1 second and 1 minute")
	}
	absolute, err := filepath.Abs(strings.TrimSpace(config.SocketPath))
	if err != nil {
		return nil, errors.New("worker credential broker: resolve socket path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 ||
		(info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0o660) {
		return nil, errors.New("worker credential broker: socket must be an existing private 0600 or shared-group 0660 Unix socket")
	}
	parent := filepath.Dir(absolute)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 ||
		(parentInfo.Mode().Perm() != 0o700 && parentInfo.Mode().Perm() != 0o710) {
		return nil, errors.New("worker credential broker: socket parent must be a private 0700 or group-traverse-only 0710 non-symlink directory")
	}
	canonicalParent, err := filepath.EvalSymlinks(parent)
	if err != nil || filepath.Clean(canonicalParent) != filepath.Clean(parent) {
		return nil, errors.New("worker credential broker: socket parent must have a stable canonical path")
	}
	verifier, err := peeridentity.NewUnixPeerVerifier(config.PeerPolicy)
	if err != nil {
		return nil, errors.New("worker credential broker: peer identity is unavailable")
	}
	dialer := &net.Dialer{Timeout: config.Timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			connection, err := dialer.DialContext(ctx, "unix", absolute)
			if err != nil {
				return nil, err
			}
			if err := verifier.Verify(connection); err != nil {
				_ = connection.Close()
				return nil, errors.New("worker credential broker: broker peer identity rejected")
			}
			return connection, nil
		},
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	return &UnixCredentialBroker{client: &http.Client{Transport: transport, Timeout: config.Timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}}, nil
}

func (broker *UnixCredentialBroker) Credential(ctx context.Context, scope RepositoryCredentialRequest) (ShortLivedCredential, error) {
	if err := validateCredentialRequest(scope); err != nil {
		return ShortLivedCredential{}, err
	}
	body, err := json.Marshal(scope)
	if err != nil {
		return ShortLivedCredential{}, errors.New("worker credential broker: encode scope")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pqcscan-credential-broker/v1/repository-credentials", bytes.NewReader(body))
	if err != nil {
		return ShortLivedCredential{}, errors.New("worker credential broker: create request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := broker.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ShortLivedCredential{}, ctx.Err()
		}
		return ShortLivedCredential{}, errors.New("worker credential broker: request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ShortLivedCredential{}, fmt.Errorf("worker credential broker: returned HTTP %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return ShortLivedCredential{}, errors.New("worker credential broker: response must be application/json")
	}
	limited := io.LimitReader(response.Body, maxCredentialBrokerResponseBytes+1)
	encoded, err := io.ReadAll(limited)
	if err != nil || int64(len(encoded)) > maxCredentialBrokerResponseBytes {
		return ShortLivedCredential{}, errors.New("worker credential broker: response exceeds limit")
	}
	var credential ShortLivedCredential
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&credential); err != nil {
		return ShortLivedCredential{}, errors.New("worker credential broker: invalid response")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ShortLivedCredential{}, errors.New("worker credential broker: response must contain one JSON value")
	}
	return credential, nil
}

func (broker *UnixCredentialBroker) ConfirmCredentialCleanup(ctx context.Context, credential ShortLivedCredential) error {
	value := providerauth.RepositoryCredentialCleanupRequest{SchemaVersion: providerauth.RepositoryCredentialLifecycleSchemaVersion,
		CredentialID: credential.CredentialID, AccessToken: credential.AccessToken}
	if providerauth.ValidateCleanupRequest(value) != nil {
		return errors.New("worker credential broker: invalid cleanup authority")
	}
	body, err := json.Marshal(value)
	if err != nil {
		return errors.New("worker credential broker: encode cleanup")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://pqcscan-credential-broker/v1/repository-credential-cleanups", bytes.NewReader(body))
	if err != nil {
		return errors.New("worker credential broker: create cleanup request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := broker.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("worker credential broker: cleanup request failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
	if response.StatusCode != http.StatusNoContent {
		return errors.New("worker credential broker: cleanup was not confirmed")
	}
	return nil
}

var _ RepositoryCredentialSource = (*UnixCredentialBroker)(nil)
var _ providerauth.RepositoryCredentialCleanupSource = (*UnixCredentialBroker)(nil)
