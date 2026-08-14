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

func NewHTTPTransport(config *tls.Config) (*http.Transport, error) {
	if config == nil || config.MinVersion < tls.VersionTLS13 || len(config.Certificates) != 1 || config.RootCAs == nil || config.ServerName == "" {
		return nil, errors.New("transport TLS: a complete TLS 1.3 client configuration is required")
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
	before, err := os.Lstat(absolute)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Size() < 1 || before.Size() > maxPEMFileBytes {
		return nil, errors.New("file must be bounded, regular, and non-symlink")
	}
	if runtime.GOOS != "windows" {
		if private && before.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("private file must use mode 0600")
		}
		if !private && before.Mode().Perm()&0o022 != 0 {
			return nil, errors.New("public trust file must not be group/other writable")
		}
	}
	file, err := os.Open(absolute)
	if err != nil {
		return nil, errors.New("open file")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxPEMFileBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxPEMFileBytes || !os.SameFile(before, after) || !bytes.Contains(body, []byte("-----BEGIN ")) {
		zero(body)
		return nil, errors.New("file changed or is not bounded PEM")
	}
	return body, nil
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
