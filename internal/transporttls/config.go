// Package transporttls loads the explicit TLS 1.3 profiles shared by the
// control plane, workers, and credential brokers. Development plaintext and
// bearer adapters remain outside this package.
package transporttls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxPEMFileBytes int64 = 4 << 20

func LoadServer(certificateFile, privateKeyFile, clientCAFile string) (*tls.Config, error) {
	certificatePEM, err := readStablePEM(certificateFile, false)
	if err != nil {
		return nil, errors.New("transport TLS: load server certificate")
	}
	privateKeyPEM, err := readStablePEM(privateKeyFile, true)
	if err != nil {
		return nil, errors.New("transport TLS: load server private key")
	}
	defer zero(privateKeyPEM)
	pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("transport TLS: server certificate and private key do not form a valid pair")
	}
	clientCAPEM, err := readStablePEM(clientCAFile, false)
	if err != nil {
		return nil, errors.New("transport TLS: load client CA")
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(clientCAPEM) {
		return nil, errors.New("transport TLS: client CA file contains no certificates")
	}
	return &tls.Config{ // #nosec G402 -- TLS 1.3 is the required minimum.
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    clientCAs,
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

func LoadBrowserServer(certificateFile, privateKeyFile, expectedServerName string, now func() time.Time) (*tls.Config, error) {
	if validateServerName(expectedServerName) != nil || now == nil {
		return nil, errors.New("transport TLS: browser server identity is invalid")
	}
	certificatePEM, err := readStablePEM(certificateFile, false)
	if err != nil {
		return nil, errors.New("transport TLS: load browser server certificate")
	}
	privateKeyPEM, err := readStablePEM(privateKeyFile, true)
	if err != nil {
		return nil, errors.New("transport TLS: load browser server private key")
	}
	defer zero(privateKeyPEM)
	pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("transport TLS: browser server certificate and private key do not form a valid pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	current := now().UTC()
	if err != nil || current.Before(leaf.NotBefore) || !current.Before(leaf.NotAfter) || leaf.VerifyHostname(expectedServerName) != nil || !serverAuthPurpose(leaf.ExtKeyUsage) {
		return nil, errors.New("transport TLS: browser server certificate is not current, purpose-bound, or exactly named")
	}
	pair.Leaf = leaf
	return &tls.Config{ // #nosec G402 -- TLS 1.3 is the required browser minimum.
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.NoClientCert, NextProtos: []string{"h2", "http/1.1"},
	}, nil
}

func serverAuthPurpose(values []x509.ExtKeyUsage) bool {
	for _, value := range values {
		if value == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func LoadClient(certificateFile, privateKeyFile, serverCAFile, serverName string) (*tls.Config, error) {
	if err := validateServerName(serverName); err != nil {
		return nil, err
	}
	certificatePEM, err := readStablePEM(certificateFile, false)
	if err != nil {
		return nil, errors.New("transport TLS: load client certificate")
	}
	privateKeyPEM, err := readStablePEM(privateKeyFile, true)
	if err != nil {
		return nil, errors.New("transport TLS: load client private key")
	}
	defer zero(privateKeyPEM)
	pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("transport TLS: client certificate and private key do not form a valid pair")
	}
	serverCAPEM, err := readStablePEM(serverCAFile, false)
	if err != nil {
		return nil, errors.New("transport TLS: load server CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverCAPEM) {
		return nil, errors.New("transport TLS: server CA file contains no certificates")
	}
	return &tls.Config{ // #nosec G402 -- TLS 1.3 and exact server verification are required.
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		RootCAs:      roots,
		ServerName:   serverName,
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

// LoadRootClient creates a TLS 1.3 client that authenticates one exact server
// name without presenting a workload certificate. It is used for browser-side
// provider/control-plane dependencies whose protocol does not require mTLS.
func LoadRootClient(serverCAFile, serverName string) (*tls.Config, error) {
	if err := validateServerName(serverName); err != nil {
		return nil, err
	}
	serverCAPEM, err := readStablePEM(serverCAFile, false)
	if err != nil {
		return nil, errors.New("transport TLS: load server CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(serverCAPEM) {
		return nil, errors.New("transport TLS: server CA file contains no certificates")
	}
	return &tls.Config{ // #nosec G402 -- TLS 1.3 and exact server verification are required.
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: serverName, NextProtos: []string{"h2", "http/1.1"},
	}, nil
}

func NewHTTPTransport(config *tls.Config) (*http.Transport, error) {
	if config == nil || config.MinVersion < tls.VersionTLS13 || len(config.Certificates) != 1 || config.RootCAs == nil || config.ServerName == "" {
		return nil, errors.New("transport TLS: a complete TLS 1.3 client configuration is required")
	}
	return &http.Transport{Proxy: nil, TLSClientConfig: config.Clone(), ForceAttemptHTTP2: true,
		MaxIdleConns: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}, nil
}

func NewRootHTTPTransport(config *tls.Config) (*http.Transport, error) {
	if config == nil || config.MinVersion < tls.VersionTLS13 || len(config.Certificates) != 0 || config.RootCAs == nil || config.ServerName == "" {
		return nil, errors.New("transport TLS: a root-only TLS 1.3 client configuration is required")
	}
	return &http.Transport{Proxy: nil, TLSClientConfig: config.Clone(), ForceAttemptHTTP2: true,
		MaxIdleConns: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}, nil
}

func readStablePEM(path string, private bool) ([]byte, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return nil, errors.New("invalid path")
	}
	resolved, before, linkTarget, err := resolveStablePEMPath(absolute)
	if err != nil || before.Size() < 1 || before.Size() > maxPEMFileBytes {
		return nil, errors.New("file must be bounded, regular, or an approved atomic mount link")
	}
	if runtime.GOOS != "windows" {
		if private && !validPrivateFileMode(before.Mode().Perm()) {
			return nil, errors.New("private file permissions are not an approved owner or CSI group-read mode")
		}
		if !private && before.Mode().Perm()&0o022 != 0 {
			return nil, errors.New("public trust file must not be group/other writable")
		}
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, errors.New("open file")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxPEMFileBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	stable := readErr == nil && statErr == nil && closeErr == nil && int64(len(body)) <= maxPEMFileBytes && os.SameFile(before, after)
	if stable && linkTarget != "" {
		resolvedAfter, afterInfo, afterLink, resolveErr := resolveStablePEMPath(absolute)
		stable = resolveErr == nil && resolvedAfter == resolved && afterLink == linkTarget && os.SameFile(before, afterInfo)
	}
	if !stable || !bytes.Contains(body, []byte("-----BEGIN ")) {
		zero(body)
		return nil, errors.New("file changed or is not bounded PEM")
	}
	return body, nil
}

func validPrivateFileMode(mode os.FileMode) bool {
	return mode&0o400 != 0 && mode&0o137 == 0
}

func resolveStablePEMPath(absolute string) (string, os.FileInfo, string, error) {
	entry, err := os.Lstat(absolute)
	if err != nil {
		return "", nil, "", err
	}
	if entry.Mode().IsRegular() && entry.Mode()&os.ModeSymlink == 0 {
		return absolute, entry, "", nil
	}
	if entry.Mode()&os.ModeSymlink == 0 {
		return "", nil, "", errors.New("not a regular file")
	}
	linkTarget, err := os.Readlink(absolute)
	if err != nil || linkTarget != filepath.Join("..data", filepath.Base(absolute)) {
		return "", nil, "", errors.New("unsupported symbolic link")
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", nil, "", err
	}
	mountRoot, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", nil, "", err
	}
	relative, err := filepath.Rel(mountRoot, resolved)
	if err != nil || relative == "." || filepath.IsAbs(relative) || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", nil, "", errors.New("symbolic link leaves mounted directory")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, "", errors.New("symbolic link target is not regular")
	}
	return resolved, info, linkTarget, nil
}

func validateServerName(value string) error {
	if len(value) < 1 || len(value) > 253 || strings.TrimSpace(value) != value || strings.ContainsAny(value, " /\\\t\r\n") {
		return errors.New("transport TLS: server name must be one exact DNS name or IP address")
	}
	if net.ParseIP(value) == nil {
		for _, label := range strings.Split(value, ".") {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("transport TLS: server name must be one exact DNS name or IP address")
			}
			for _, character := range label {
				if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-') {
					return errors.New("transport TLS: server name must be one exact DNS name or IP address")
				}
			}
		}
	}
	return nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
