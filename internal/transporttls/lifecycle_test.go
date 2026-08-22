package transporttls

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type opaqueEd25519Signer struct{ private ed25519.PrivateKey }

func (signer *opaqueEd25519Signer) Public() crypto.PublicKey {
	return signer.private.Public()
}

func (signer *opaqueEd25519Signer) Sign(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	return signer.private.Sign(random, message, options)
}

type lifecycleClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *lifecycleClock) Time() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *lifecycleClock) Advance(duration time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(duration)
	c.mu.Unlock()
}

type mutableConfigSource struct {
	mu     sync.Mutex
	config *tls.Config
	err    error
	loads  int
}

func (s *mutableConfigSource) LoadTLSConfig(context.Context) (*tls.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	if s.err != nil {
		return nil, s.err
	}
	return s.config.Clone(), nil
}

func (s *mutableConfigSource) Set(config *tls.Config, err error) {
	s.mu.Lock()
	s.config, s.err = config, err
	s.mu.Unlock()
}

func (s *mutableConfigSource) Loads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loads
}

type lifecycleAuthority struct {
	certificate *x509.Certificate
	privateKey  ed25519.PrivateKey
	pool        *x509.CertPool
}

func newLocalUnstartedTLSServer(t *testing.T, handler http.Handler, tlsConfig *tls.Config) *httptest.Server {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.TLS = tlsConfig
	server.StartTLS()
	return server
}

func newLifecycleAuthority(t *testing.T, now time.Time, serial int64) lifecycleAuthority {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "PQCScan lifecycle test CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	return lifecycleAuthority{certificate: certificate, privateKey: private, pool: pool}
}

func (a lifecycleAuthority) issue(t *testing.T, now time.Time, serial int64, usage x509.ExtKeyUsage, dnsName, spiffeID string) tls.Certificate {
	return a.issueFor(t, now, serial, usage, dnsName, spiffeID, 20*time.Minute)
}

func (a lifecycleAuthority) issueFor(t *testing.T, now time.Time, serial int64, usage x509.ExtKeyUsage, dnsName, spiffeID string, lifetime time.Duration) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "PQCScan lifecycle workload"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	if dnsName != "" {
		template.DNSNames = []string{dnsName}
	}
	if spiffeID != "" {
		identity, err := url.Parse(spiffeID)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{identity}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, public, a.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, a.certificate.Raw}, PrivateKey: private, Leaf: leaf}
}

func TestClientLifecycleNeverUsesExpiredLastKnownGoodMaterial(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := &lifecycleClock{now: now}
	authority := newLifecycleAuthority(t, now, 1)
	identity := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	certificate := authority.issueFor(t, now, 2, x509.ExtKeyUsageClientAuth, "", identity, 2*time.Minute)
	source := &mutableConfigSource{config: lifecycleClientConfig(authority, certificate)}
	manager, err := NewClientLifecycle(t.Context(), source, identity, LifecycleConfig{ReloadInterval: time.Second,
		RefreshBefore: time.Minute, MaxStaleness: 10 * time.Minute, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	source.Set(nil, errors.New("issuer unavailable"))
	clock.Advance(3 * time.Minute)
	if _, err := manager.Current(t.Context()); err == nil {
		t.Fatal("expired last-known-good certificate accepted")
	}
}

func lifecycleClientConfig(authority lifecycleAuthority, certificate tls.Certificate) *tls.Config {
	return &tls.Config{ // #nosec G402 -- test configuration enforces TLS 1.3.
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, RootCAs: authority.pool,
		ServerName: "localhost", NextProtos: []string{"h2", "http/1.1"}}
}

func lifecycleServerConfig(authority lifecycleAuthority, certificate tls.Certificate) *tls.Config {
	return &tls.Config{ // #nosec G402 -- test configuration enforces TLS 1.3.
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{certificate}, ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs: authority.pool, NextProtos: []string{"h2", "http/1.1"}}
}

func TestLifecycleRotatesClientServerAndTrustMaterialAtomically(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := &lifecycleClock{now: now}
	identity := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	firstCA := newLifecycleAuthority(t, now, 1)
	secondCA := newLifecycleAuthority(t, now, 2)
	firstClient := lifecycleClientConfig(firstCA, firstCA.issue(t, now, 11, x509.ExtKeyUsageClientAuth, "", identity))
	firstServer := lifecycleServerConfig(firstCA, firstCA.issue(t, now, 12, x509.ExtKeyUsageServerAuth, "localhost", ""))
	secondClient := lifecycleClientConfig(secondCA, secondCA.issue(t, now, 21, x509.ExtKeyUsageClientAuth, "", identity))
	secondServer := lifecycleServerConfig(secondCA, secondCA.issue(t, now, 22, x509.ExtKeyUsageServerAuth, "localhost", ""))
	clientSource := &mutableConfigSource{config: firstClient}
	serverSource := &mutableConfigSource{config: firstServer}
	settings := LifecycleConfig{ReloadInterval: time.Second, RefreshBefore: time.Minute,
		MaxStaleness: 5 * time.Second, Now: clock.Time}
	clientManager, err := NewClientLifecycle(t.Context(), clientSource, identity, settings)
	if err != nil {
		t.Fatal(err)
	}
	serverManager, err := NewServerLifecycle(t.Context(), serverSource, settings)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := serverManager.ServerTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	var observedSerial atomic.Int64
	server := newLocalUnstartedTLSServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.TLS == nil || len(request.TLS.VerifiedChains) == 0 || len(request.TLS.PeerCertificates) == 0 {
			http.Error(writer, "missing identity", http.StatusUnauthorized)
			return
		}
		observedSerial.Store(request.TLS.PeerCertificates[0].SerialNumber.Int64())
		writer.WriteHeader(http.StatusNoContent)
	}), serverTLS)
	defer server.Close()
	transport, err := NewLifecycleHTTPTransport(clientManager)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request := func(wantSerial int64) {
		response, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent || observedSerial.Load() != wantSerial {
			t.Fatalf("status=%d serial=%d", response.StatusCode, observedSerial.Load())
		}
	}
	request(11)
	clientSource.Set(secondClient, nil)
	serverSource.Set(secondServer, nil)
	clock.Advance(2 * time.Second)
	transport.CloseIdleConnections()
	request(21)
	if clientSource.Loads() != 2 || serverSource.Loads() != 2 {
		t.Fatalf("client loads=%d server loads=%d", clientSource.Loads(), serverSource.Loads())
	}
}

func TestClientLifecyclePinsIdentityAndBoundsLastKnownGood(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := &lifecycleClock{now: now}
	authority := newLifecycleAuthority(t, now, 1)
	identity := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	valid := lifecycleClientConfig(authority, authority.issue(t, now, 2, x509.ExtKeyUsageClientAuth, "", identity))
	wrong := lifecycleClientConfig(authority, authority.issue(t, now, 3, x509.ExtKeyUsageClientAuth, "",
		"spiffe://pqcscan.test/organizations/org-002/runners/runner-002"))
	source := &mutableConfigSource{config: valid}
	manager, err := NewClientLifecycle(t.Context(), source, identity, LifecycleConfig{ReloadInterval: time.Second,
		RefreshBefore: time.Minute, MaxStaleness: 5 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	source.Set(wrong, nil)
	if err := manager.Refresh(t.Context()); err == nil {
		t.Fatal("wrong renewed identity accepted")
	}
	clock.Advance(2 * time.Second)
	if _, err := manager.Current(t.Context()); err != nil {
		t.Fatalf("bounded last-known-good material rejected early: %v", err)
	}
	source.Set(nil, errors.New("issuer unavailable"))
	clock.Advance(5 * time.Second)
	if _, err := manager.Current(t.Context()); err == nil {
		t.Fatal("stale material accepted after the last-known-good window")
	}
}

func TestClientLifecycleRejectsAmbiguousExpectedSPIFFEIdentity(t *testing.T) {
	for _, identity := range []string{
		"",
		"https://pqcscan.test/organizations/org-001/runners/runner-001",
		"spiffe://PQCScan.test/organizations/org-001/runners/runner-001",
		"spiffe://pqcscan.test:443/organizations/org-001/runners/runner-001",
		"spiffe://pqcscan..test/organizations/org-001/runners/runner-001",
		"spiffe://-pqcscan.test/organizations/org-001/runners/runner-001",
		"spiffe://pqcscan.test/organizations//runners/runner-001",
		"spiffe://pqcscan.test/organizations/org-001/runners/../runner-001",
		"spiffe://pqcscan.test/organizations/org-001/runners/runner-001?role=admin",
	} {
		t.Run(identity, func(t *testing.T) {
			if _, err := newConfigManager(clientLifecycle, ConfigSourceFunc(func(context.Context) (*tls.Config, error) {
				return nil, errors.New("not reached")
			}), identity, LifecycleConfig{}); err == nil {
				t.Fatal("ambiguous SPIFFE identity accepted")
			}
		})
	}
}

func TestClientLifecycleRejectsProviderBypassConfiguration(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority := newLifecycleAuthority(t, now, 1)
	identity := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	certificate := authority.issue(t, now, 2, x509.ExtKeyUsageClientAuth, "", identity)
	otherCertificate := authority.issue(t, now, 3, x509.ExtKeyUsageClientAuth, "", identity)
	base := lifecycleClientConfig(authority, certificate)
	for name, mutate := range map[string]func(*tls.Config){
		"maximum TLS 1.2": func(config *tls.Config) { config.MaxVersion = tls.VersionTLS12 },
		"empty roots":     func(config *tls.Config) { config.RootCAs = x509.NewCertPool() },
		"unsafe callback": func(config *tls.Config) {
			config.VerifyConnection = func(tls.ConnectionState) error { return nil }
		},
		"invalid name": func(config *tls.Config) { config.ServerName = "https://localhost" },
		"wrong key": func(config *tls.Config) {
			config.Certificates[0].PrivateKey = otherCertificate.PrivateKey
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base.Clone()
			candidate.Certificates = append([]tls.Certificate(nil), base.Certificates...)
			mutate(candidate)
			if _, err := NewClientLifecycle(t.Context(), &mutableConfigSource{config: candidate}, identity, LifecycleConfig{}); err == nil {
				t.Fatal("unsafe provider configuration accepted")
			}
		})
	}
}

func TestClientLifecycleAcceptsOpaqueNonExportableSignerContract(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority := newLifecycleAuthority(t, now, 1)
	identity := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	certificate := authority.issue(t, now, 2, x509.ExtKeyUsageClientAuth, "", identity)
	private := certificate.PrivateKey.(ed25519.PrivateKey)
	certificate.PrivateKey = &opaqueEd25519Signer{private: private}
	manager, err := NewClientLifecycle(t.Context(), &mutableConfigSource{config: lifecycleClientConfig(authority, certificate)}, identity, LifecycleConfig{})
	if err != nil {
		t.Fatal(err)
	}
	current, err := manager.Current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, exposed := current.Certificates[0].PrivateKey.(ed25519.PrivateKey); exposed {
		t.Fatal("TLS lifecycle converted an opaque signer into exportable key bytes")
	}
	if _, ok := current.Certificates[0].PrivateKey.(crypto.Signer); !ok {
		t.Fatal("TLS lifecycle did not preserve the opaque signer")
	}
}

func TestConcurrentLifecycleRefreshPublishesOneCompleteSnapshot(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := &lifecycleClock{now: now}
	authority := newLifecycleAuthority(t, now, 1)
	identity := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	first := lifecycleClientConfig(authority, authority.issue(t, now, 2, x509.ExtKeyUsageClientAuth, "", identity))
	second := lifecycleClientConfig(authority, authority.issue(t, now, 3, x509.ExtKeyUsageClientAuth, "", identity))
	source := &mutableConfigSource{config: first}
	manager, err := NewClientLifecycle(t.Context(), source, identity, LifecycleConfig{ReloadInterval: time.Second,
		RefreshBefore: time.Minute, MaxStaleness: 5 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	source.Set(second, nil)
	clock.Advance(2 * time.Second)
	var wait sync.WaitGroup
	for range 32 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			config, err := manager.Current(context.Background())
			if err != nil {
				t.Errorf("current configuration: %v", err)
				return
			}
			if len(config.Certificates) != 1 || config.Certificates[0].Leaf == nil {
				t.Errorf("incomplete certificate snapshot")
				return
			}
			if config.Certificates[0].Leaf.SerialNumber.Int64() != 3 {
				t.Errorf("serial=%v", config.Certificates[0].Leaf.SerialNumber)
			}
		}()
	}
	wait.Wait()
	if source.Loads() != 2 {
		t.Fatalf("concurrent refresh loaded provider %d times", source.Loads())
	}
}

func TestLifecycleSnapshotsDoNotShareMutableCertificateOrTrustState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority := newLifecycleAuthority(t, now, 1)
	identity := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	config := lifecycleClientConfig(authority, authority.issue(t, now, 2, x509.ExtKeyUsageClientAuth, "", identity))
	manager, err := NewClientLifecycle(t.Context(), &mutableConfigSource{config: config}, identity, LifecycleConfig{})
	if err != nil {
		t.Fatal(err)
	}
	first, err := manager.Current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first.Certificates[0].Certificate[0][0] ^= 0xff
	first.Certificates[0].Leaf.SerialNumber.SetInt64(999)
	first.RootCAs = x509.NewCertPool()
	second, err := manager.Current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(second.Certificates[0].Certificate[0])
	if err != nil || leaf.SerialNumber.Int64() != 2 || second.Certificates[0].Leaf.SerialNumber.Int64() != 2 || len(second.RootCAs.Subjects()) != 1 {
		t.Fatalf("published snapshot was mutable: leaf=%v error=%v roots=%d", leaf, err, len(second.RootCAs.Subjects()))
	}
}
