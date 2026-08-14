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
)

const maxCredentialBrokerResponseBytes int64 = 16 << 10

// UnixCredentialBroker resolves provider credentials through a private local
// sidecar socket. The worker never reads a GitHub App private key or stores an
// installation token on disk.
type UnixCredentialBroker struct {
	client *http.Client
}

func NewUnixCredentialBroker(socketPath string, timeout time.Duration) (*UnixCredentialBroker, error) {
	if timeout < time.Second || timeout > time.Minute {
		return nil, errors.New("worker credential broker: timeout must be between 1 second and 1 minute")
	}
	absolute, err := filepath.Abs(strings.TrimSpace(socketPath))
	if err != nil {
		return nil, errors.New("worker credential broker: resolve socket path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("worker credential broker: socket must be an existing private Unix socket")
	}
	parent := filepath.Dir(absolute)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 || parentInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("worker credential broker: socket parent must be a private non-symlink directory")
	}
	canonicalParent, err := filepath.EvalSymlinks(parent)
	if err != nil || filepath.Clean(canonicalParent) != filepath.Clean(parent) {
		return nil, errors.New("worker credential broker: socket parent must have a stable canonical path")
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", absolute)
		},
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	return &UnixCredentialBroker{client: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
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

var _ RepositoryCredentialSource = (*UnixCredentialBroker)(nil)
