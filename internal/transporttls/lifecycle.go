package transporttls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultReloadInterval = 30 * time.Second
	defaultRefreshBefore  = 5 * time.Minute
	defaultMaxStaleness   = 2 * time.Minute
)

type ConfigSource interface {
	LoadTLSConfig(context.Context) (*tls.Config, error)
}

type ConfigSourceFunc func(context.Context) (*tls.Config, error)

func (f ConfigSourceFunc) LoadTLSConfig(ctx context.Context) (*tls.Config, error) {
	return f(ctx)
}

type FileClientSource struct {
	CertificateFile string
	PrivateKeyFile  string
	ServerCAFile    string
	ServerName      string
}

func (s FileClientSource) LoadTLSConfig(ctx context.Context) (*tls.Config, error) {
	if err := ctx.Err(); err != nil {
		return nil, errors.New("transport TLS lifecycle: client material unavailable")
	}
	return LoadClient(s.CertificateFile, s.PrivateKeyFile, s.ServerCAFile, s.ServerName)
}

type FileServerSource struct {
	CertificateFile string
	PrivateKeyFile  string
	ClientCAFile    string
}

func (s FileServerSource) LoadTLSConfig(ctx context.Context) (*tls.Config, error) {
	if err := ctx.Err(); err != nil {
		return nil, errors.New("transport TLS lifecycle: server material unavailable")
	}
	return LoadServer(s.CertificateFile, s.PrivateKeyFile, s.ClientCAFile)
}

type LifecycleConfig struct {
	ReloadInterval time.Duration
	RefreshBefore  time.Duration
	MaxStaleness   time.Duration
	Now            func() time.Time
}

type lifecycleKind uint8

const (
	clientLifecycle lifecycleKind = iota + 1
	serverLifecycle
)

type configSnapshot struct {
	config    *tls.Config
	loadedAt  time.Time
	notAfter  time.Time
	nextCheck time.Time
}

// ConfigManager atomically refreshes complete TLS configurations. A source may
// read rotated files or obtain a new SVID from a platform-specific provider.
// Previously accepted material is used only while it remains unexpired and
// within the configured last-known-good window.
type ConfigManager struct {
	kind             lifecycleKind
	source           ConfigSource
	expectedSPIFFEID string
	reloadInterval   time.Duration
	refreshBefore    time.Duration
	maxStaleness     time.Duration
	now              func() time.Time

	mu      sync.Mutex
	current *configSnapshot
}

func NewClientLifecycle(ctx context.Context, source ConfigSource, expectedSPIFFEID string, config LifecycleConfig) (*ConfigManager, error) {
	manager, err := newConfigManager(clientLifecycle, source, expectedSPIFFEID, config)
	if err != nil {
		return nil, err
	}
	if err := manager.refreshLocked(ctx, true); err != nil {
		return nil, err
	}
	return manager, nil
}

func NewServerLifecycle(ctx context.Context, source ConfigSource, config LifecycleConfig) (*ConfigManager, error) {
	manager, err := newConfigManager(serverLifecycle, source, "", config)
	if err != nil {
		return nil, err
	}
	if err := manager.refreshLocked(ctx, true); err != nil {
		return nil, err
	}
	return manager, nil
}

func newConfigManager(kind lifecycleKind, source ConfigSource, expectedSPIFFEID string, config LifecycleConfig) (*ConfigManager, error) {
	if source == nil || (kind != clientLifecycle && kind != serverLifecycle) {
		return nil, errors.New("transport TLS lifecycle: valid source and lifecycle kind are required")
	}
	config = normalizedLifecycleConfig(config)
	if err := validateLifecycleConfig(config); err != nil {
		return nil, err
	}
	if kind == clientLifecycle {
		if err := validateSPIFFEID(expectedSPIFFEID); err != nil {
			return nil, err
		}
	}
	return &ConfigManager{kind: kind, source: source, expectedSPIFFEID: expectedSPIFFEID,
		reloadInterval: config.ReloadInterval, refreshBefore: config.RefreshBefore,
		maxStaleness: config.MaxStaleness, now: config.Now}, nil
}

func normalizedLifecycleConfig(config LifecycleConfig) LifecycleConfig {
	if config.ReloadInterval == 0 {
		config.ReloadInterval = defaultReloadInterval
	}
	if config.RefreshBefore == 0 {
		config.RefreshBefore = defaultRefreshBefore
	}
	if config.MaxStaleness == 0 {
		config.MaxStaleness = defaultMaxStaleness
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return config
}

func validateLifecycleConfig(config LifecycleConfig) error {
	if config.ReloadInterval < time.Second || config.ReloadInterval > time.Hour ||
		config.RefreshBefore < time.Second || config.RefreshBefore > 24*time.Hour ||
		config.MaxStaleness < time.Second || config.MaxStaleness > 24*time.Hour || config.Now == nil {
		return errors.New("transport TLS lifecycle: reload, renewal, and staleness bounds are invalid")
	}
	return nil
}

func validateSPIFFEID(value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "spiffe" || parsed.Host == "" || parsed.Host != parsed.Hostname() ||
		parsed.Host != strings.ToLower(parsed.Host) || parsed.User != nil || parsed.Opaque != "" || parsed.ForceQuery ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" || parsed.Path == "" || parsed.Path == "/" ||
		!strings.HasPrefix(parsed.Path, "/") || strings.Contains(parsed.Path, "//") || parsed.String() != value {
		return errors.New("transport TLS lifecycle: one exact SPIFFE identity is required")
	}
	if !validSPIFFETrustDomain(parsed.Host) {
		return errors.New("transport TLS lifecycle: one exact SPIFFE identity is required")
	}
	for _, segment := range strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return errors.New("transport TLS lifecycle: one exact SPIFFE identity is required")
		}
	}
	return nil
}

func validSPIFFETrustDomain(value string) bool {
	if len(value) < 1 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
				return false
			}
		}
	}
	return true
}

func (m *ConfigManager) Current(ctx context.Context) (*tls.Config, error) {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("transport TLS lifecycle: manager and active context are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	if m.current != nil && now.Before(m.current.nextCheck) && now.Before(m.current.notAfter) {
		return cloneTLSConfig(m.current.config), nil
	}
	if err := m.refreshLocked(ctx, false); err != nil {
		return nil, err
	}
	return cloneTLSConfig(m.current.config), nil
}

// Refresh forces a provider read. A failed refresh never replaces the current
// immutable snapshot and is returned even while last-known-good material is
// still temporarily usable by Current.
func (m *ConfigManager) Refresh(ctx context.Context) error {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("transport TLS lifecycle: manager and active context are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refreshLocked(ctx, true)
}

func (m *ConfigManager) refreshLocked(ctx context.Context, force bool) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("transport TLS lifecycle: refreshed material is unavailable or invalid")
	}
	now := m.now().UTC()
	if !force && m.current != nil && now.Before(m.current.nextCheck) && now.Before(m.current.notAfter) {
		return nil
	}
	loaded, err := m.source.LoadTLSConfig(ctx)
	if err == nil {
		var notAfter time.Time
		notAfter, err = m.validate(loaded, now)
		if err == nil {
			nextCheck := now.Add(m.reloadInterval)
			refreshAt := notAfter.Add(-m.refreshBefore)
			if refreshAt.Before(nextCheck) {
				nextCheck = refreshAt
			}
			m.current = &configSnapshot{config: cloneTLSConfig(loaded), loadedAt: now, notAfter: notAfter, nextCheck: nextCheck}
			return nil
		}
	}
	if !force && m.lastKnownGoodAllowed(now) {
		m.current.nextCheck = now.Add(m.reloadInterval)
		return nil
	}
	return errors.New("transport TLS lifecycle: refreshed material is unavailable or invalid")
}

func (m *ConfigManager) lastKnownGoodAllowed(now time.Time) bool {
	return m.current != nil && !now.Before(m.current.loadedAt) && now.Before(m.current.notAfter) && now.Sub(m.current.loadedAt) <= m.maxStaleness
}

func (m *ConfigManager) validate(config *tls.Config, now time.Time) (time.Time, error) {
	if config == nil || config.MinVersion < tls.VersionTLS13 || config.InsecureSkipVerify || len(config.Certificates) != 1 ||
		config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13 || len(config.Certificates[0].Certificate) < 1 ||
		config.Certificates[0].PrivateKey == nil || config.GetCertificate != nil || config.GetClientCertificate != nil ||
		config.GetConfigForClient != nil || config.VerifyPeerCertificate != nil || config.VerifyConnection != nil {
		return time.Time{}, errors.New("transport TLS lifecycle: incomplete TLS 1.3 configuration")
	}
	leaf, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil || now.Before(leaf.NotBefore.UTC()) || !now.Before(leaf.NotAfter.UTC()) ||
		leaf.NotAfter.UTC().Sub(now) <= m.refreshBefore || !certificateMatchesPrivateKey(leaf, config.Certificates[0].PrivateKey) {
		return time.Time{}, errors.New("transport TLS lifecycle: certificate is invalid or too close to expiry")
	}
	if m.kind == clientLifecycle {
		if config.RootCAs == nil || len(config.RootCAs.Subjects()) == 0 || validateServerName(config.ServerName) != nil || len(leaf.URIs) != 1 ||
			len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 || !hasOnlyUsage(leaf, x509.ExtKeyUsageClientAuth) {
			return time.Time{}, errors.New("transport TLS lifecycle: client certificate identity or trust is invalid")
		}
		identity := leaf.URIs[0].String()
		if err := validateSPIFFEID(identity); err != nil || identity != m.expectedSPIFFEID {
			return time.Time{}, errors.New("transport TLS lifecycle: client certificate identity or trust is invalid")
		}
	} else if config.ClientCAs == nil || len(config.ClientCAs.Subjects()) == 0 || config.ClientAuth != tls.VerifyClientCertIfGiven ||
		!hasOnlyUsage(leaf, x509.ExtKeyUsageServerAuth) {
		return time.Time{}, errors.New("transport TLS lifecycle: server certificate identity or client trust is invalid")
	}
	return leaf.NotAfter.UTC(), nil
}

func hasOnlyUsage(certificate *x509.Certificate, expected x509.ExtKeyUsage) bool {
	return len(certificate.ExtKeyUsage) == 1 && certificate.ExtKeyUsage[0] == expected
}

func certificateMatchesPrivateKey(certificate *x509.Certificate, privateKey any) bool {
	signer, ok := privateKey.(crypto.Signer)
	if !ok || signer.Public() == nil {
		return false
	}
	certificatePublic, certificateErr := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	signerPublic, signerErr := x509.MarshalPKIXPublicKey(signer.Public())
	return certificateErr == nil && signerErr == nil && bytes.Equal(certificatePublic, signerPublic)
}

func cloneTLSConfig(config *tls.Config) *tls.Config {
	clone := config.Clone()
	clone.Certificates = make([]tls.Certificate, len(config.Certificates))
	for index, certificate := range config.Certificates {
		copy := certificate
		copy.Certificate = make([][]byte, len(certificate.Certificate))
		for chainIndex, der := range certificate.Certificate {
			copy.Certificate[chainIndex] = append([]byte(nil), der...)
		}
		copy.OCSPStaple = append([]byte(nil), certificate.OCSPStaple...)
		copy.SignedCertificateTimestamps = make([][]byte, len(certificate.SignedCertificateTimestamps))
		for timestampIndex, timestamp := range certificate.SignedCertificateTimestamps {
			copy.SignedCertificateTimestamps[timestampIndex] = append([]byte(nil), timestamp...)
		}
		copy.Leaf = nil
		if len(copy.Certificate) > 0 {
			copy.Leaf, _ = x509.ParseCertificate(copy.Certificate[0])
		}
		clone.Certificates[index] = copy
	}
	if config.RootCAs != nil {
		clone.RootCAs = config.RootCAs.Clone()
	}
	if config.ClientCAs != nil {
		clone.ClientCAs = config.ClientCAs.Clone()
	}
	return clone
}

func (m *ConfigManager) ServerTLSConfig() (*tls.Config, error) {
	if m == nil || m.kind != serverLifecycle {
		return nil, errors.New("transport TLS lifecycle: server manager is required")
	}
	return &tls.Config{ // #nosec G402 -- each returned snapshot requires TLS 1.3.
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello == nil {
				return nil, errors.New("transport TLS lifecycle: client hello is required")
			}
			return m.Current(hello.Context())
		},
	}, nil
}

func NewLifecycleHTTPTransport(manager *ConfigManager) (*http.Transport, error) {
	return newLifecycleHTTPTransport(manager, "")
}

// NewSPIFFELifecycleHTTPTransport retains ordinary CA and DNS verification and
// additionally pins one exact server SPIFFE URI. The manager separately pins
// the client's own SPIFFE identity before publishing each certificate snapshot.
func NewSPIFFELifecycleHTTPTransport(manager *ConfigManager, expectedServerSPIFFEID string) (*http.Transport, error) {
	if err := validateSPIFFEID(expectedServerSPIFFEID); err != nil {
		return nil, errors.New("transport TLS lifecycle: exact server SPIFFE identity is required")
	}
	return newLifecycleHTTPTransport(manager, expectedServerSPIFFEID)
}

func newLifecycleHTTPTransport(manager *ConfigManager, expectedServerSPIFFEID string) (*http.Transport, error) {
	if manager == nil || manager.kind != clientLifecycle {
		return nil, errors.New("transport TLS lifecycle: client manager is required")
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{Proxy: nil, ForceAttemptHTTP2: true,
		MaxIdleConns: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			config, err := manager.Current(ctx)
			if err != nil {
				return nil, err
			}
			if expectedServerSPIFFEID != "" {
				config.VerifyConnection = func(state tls.ConnectionState) error {
					if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) < 1 || len(state.VerifiedChains[0]) < 1 {
						return errors.New("transport TLS lifecycle: authenticate server identity")
					}
					leaf := state.VerifiedChains[0][0]
					if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0].String() != expectedServerSPIFFEID ||
						len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 {
						return errors.New("transport TLS lifecycle: authenticate server identity")
					}
					return nil
				}
			}
			raw, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, errors.New("transport TLS lifecycle: connect to server")
			}
			connection := tls.Client(raw, config)
			handshakeContext, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := connection.HandshakeContext(handshakeContext); err != nil {
				raw.Close()
				return nil, errors.New("transport TLS lifecycle: authenticate server")
			}
			return connection, nil
		}}, nil
}

var _ ConfigSource = ConfigSourceFunc(nil)
var _ ConfigSource = FileClientSource{}
var _ ConfigSource = FileServerSource{}
