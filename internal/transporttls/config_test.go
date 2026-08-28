package transporttls

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type certificateFixture struct {
	caFile         string
	serverCertFile string
	serverKeyFile  string
	clientCertFile string
	clientKeyFile  string
}

func newCertificateFixture(t *testing.T) certificateFixture {
	t.Helper()
	now := time.Now().UTC()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PQCScan Local Test CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(serial int64, commonName string, usages []x509.ExtKeyUsage, dnsNames []string, uriValue string) ([]byte, []byte) {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: commonName},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: usages, DNSNames: dnsNames}
		if uriValue != "" {
			identity, err := url.Parse(uriValue)
			if err != nil {
				t.Fatal(err)
			}
			template.URIs = []*url.URL{identity}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, caCertificate, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		privateDER, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	}
	directory := t.TempDir()
	write := func(name string, body []byte, mode os.FileMode) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, body, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverCert, serverKey := issue(2, "pqcscan-api", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"localhost"},
		"spiffe://pqcscan.test/organizations/org-001/credential-brokers/broker-001")
	clientCert, clientKey := issue(3, "runner-001", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil,
		"spiffe://pqcscan.test/organizations/org-001/runners/runner-001")
	return certificateFixture{
		caFile:         write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644),
		serverCertFile: write("server.pem", serverCert, 0o644), serverKeyFile: write("server-key.pem", serverKey, 0o600),
		clientCertFile: write("client.pem", clientCert, 0o644), clientKeyFile: write("client-key.pem", clientKey, 0o600),
	}
}

func TestFileIdentityChecksRequireExactPurposeBoundSPIFFEIdentity(t *testing.T) {
	fixture := newCertificateFixture(t)
	clientID := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	serverID := "spiffe://pqcscan.test/organizations/org-001/credential-brokers/broker-001"
	if err := CheckClientFiles(t.Context(), FileClientSource{CertificateFile: fixture.clientCertFile,
		PrivateKeyFile: fixture.clientKeyFile, ServerCAFile: fixture.caFile, ServerName: "localhost"}, clientID); err != nil {
		t.Fatal(err)
	}
	if err := CheckServerFiles(t.Context(), FileServerSource{CertificateFile: fixture.serverCertFile,
		PrivateKeyFile: fixture.serverKeyFile, ClientCAFile: fixture.caFile}, serverID, "localhost"); err != nil {
		t.Fatal(err)
	}
	if err := CheckClientFiles(t.Context(), FileClientSource{CertificateFile: fixture.clientCertFile,
		PrivateKeyFile: fixture.clientKeyFile, ServerCAFile: fixture.caFile, ServerName: "localhost"}, serverID); err == nil {
		t.Fatal("wrong client role accepted")
	}
	if err := CheckServerFiles(t.Context(), FileServerSource{CertificateFile: fixture.serverCertFile,
		PrivateKeyFile: fixture.serverKeyFile, ClientCAFile: fixture.caFile}, clientID, "localhost"); err == nil {
		t.Fatal("wrong server role accepted")
	}
}

func TestGeneratedLocalCertificatesExerciseMutualTLS13(t *testing.T) {
	fixture := newCertificateFixture(t)
	serverTLS, err := LoadServer(fixture.serverCertFile, fixture.serverKeyFile, fixture.caFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.TLS == nil || request.TLS.Version != tls.VersionTLS13 || len(request.TLS.VerifiedChains) == 0 || len(request.TLS.PeerCertificates) == 0 {
			http.Error(writer, "missing verified client identity", http.StatusUnauthorized)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	clientTLS, err := LoadClient(fixture.clientCertFile, fixture.clientKeyFile, fixture.caFile, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := NewHTTPTransport(clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d", response.StatusCode)
	}
}

func TestRootOnlyClientExercisesTLS13WithoutClientIdentity(t *testing.T) {
	fixture := newCertificateFixture(t)
	serverTLS, err := LoadServer(fixture.serverCertFile, fixture.serverKeyFile, fixture.caFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.TLS == nil || request.TLS.Version != tls.VersionTLS13 || len(request.TLS.PeerCertificates) != 0 {
			http.Error(writer, "unexpected transport identity", http.StatusUnauthorized)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	clientTLS, err := LoadRootClient(fixture.caFile, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	transport, err := NewRootHTTPTransport(clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d", response.StatusCode)
	}
	if _, err := NewRootHTTPTransport(&tls.Config{MinVersion: tls.VersionTLS13}); err == nil { // #nosec G402 -- negative test fixture.
		t.Fatal("incomplete root-only client accepted")
	}
}

func TestBrowserServerRequiresExactCurrentServerPurpose(t *testing.T) {
	fixture := newCertificateFixture(t)
	if _, err := LoadBrowserServer(fixture.serverCertFile, fixture.serverKeyFile, "localhost", time.Now); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBrowserServer(fixture.serverCertFile, fixture.serverKeyFile, "substituted.example", time.Now); err == nil {
		t.Fatal("substituted browser server name accepted")
	}
	if _, err := LoadBrowserServer(fixture.clientCertFile, fixture.clientKeyFile, "localhost", time.Now); err == nil {
		t.Fatal("client-purpose certificate accepted as browser server")
	}
}

func TestLifecycleHTTPTransportPinsClientAndServerSPIFFEIdentities(t *testing.T) {
	fixture := newCertificateFixture(t)
	serverTLS, err := LoadServer(fixture.serverCertFile, fixture.serverKeyFile, fixture.caFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	manager, err := NewClientLifecycle(t.Context(), FileClientSource{CertificateFile: fixture.clientCertFile,
		PrivateKeyFile: fixture.clientKeyFile, ServerCAFile: fixture.caFile, ServerName: "localhost"},
		"spiffe://pqcscan.test/organizations/org-001/runners/runner-001", LifecycleConfig{})
	if err != nil {
		t.Fatal(err)
	}
	transport, err := NewSPIFFELifecycleHTTPTransport(manager,
		"spiffe://pqcscan.test/organizations/org-001/credential-brokers/broker-001")
	if err != nil {
		t.Fatal(err)
	}
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d", response.StatusCode)
	}
	wrongTransport, err := NewSPIFFELifecycleHTTPTransport(manager,
		"spiffe://pqcscan.test/organizations/org-001/credential-brokers/substituted")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&http.Client{Transport: wrongTransport, Timeout: 5 * time.Second}).Get(server.URL); err == nil {
		t.Fatal("substituted server SPIFFE identity accepted")
	}
}

func TestTLSConfigurationRejectsPublicKeysAndInvalidAuthority(t *testing.T) {
	fixture := newCertificateFixture(t)
	if err := os.Chmod(fixture.clientKeyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClient(fixture.clientCertFile, fixture.clientKeyFile, fixture.caFile, "localhost"); err == nil {
		t.Fatal("public client private key accepted")
	}
	if err := os.Chmod(fixture.clientKeyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, serverName := range []string{"", "https://localhost", "localhost:443", "bad name"} {
		if _, err := LoadClient(fixture.clientCertFile, fixture.clientKeyFile, fixture.caFile, serverName); err == nil {
			t.Fatalf("invalid server name %q accepted", serverName)
		}
	}
	if err := os.Chmod(fixture.caFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(fixture.serverCertFile, fixture.serverKeyFile, fixture.caFile); err == nil {
		t.Fatal("group/other-writable trust root accepted")
	}
}

func TestTLSConfigurationAcceptsReadOnlyCSIGroupHandoff(t *testing.T) {
	fixture := newCertificateFixture(t)
	for _, mode := range []os.FileMode{0o400, 0o440, 0o600, 0o640} {
		if err := os.Chmod(fixture.clientKeyFile, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClient(fixture.clientCertFile, fixture.clientKeyFile, fixture.caFile, "localhost"); err != nil {
			t.Fatalf("approved private-key mode %04o rejected: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o200, 0o410, 0o604, 0o620, 0o660} {
		if err := os.Chmod(fixture.clientKeyFile, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadClient(fixture.clientCertFile, fixture.clientKeyFile, fixture.caFile, "localhost"); err == nil {
			t.Fatalf("unsafe private-key mode %04o accepted", mode)
		}
	}
}

func TestTLSConfigurationAcceptsOnlyContainedAtomicMountLinks(t *testing.T) {
	fixture := newCertificateFixture(t)
	directory := filepath.Dir(fixture.clientCertFile)
	version := filepath.Join(directory, "..2026_08_16_00_00_00")
	if err := os.Mkdir(version, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fixture.caFile, fixture.clientCertFile, fixture.clientKeyFile} {
		name := filepath.Base(path)
		if err := os.Rename(path, filepath.Join(version, name)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..data", name), path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Base(version), filepath.Join(directory, "..data")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fixture.caFile, fixture.clientCertFile, fixture.clientKeyFile} {
		if _, _, _, err := resolveStablePEMPath(path); err != nil {
			t.Fatalf("atomic mount path %s rejected: %v", filepath.Base(path), err)
		}
	}
	if _, err := LoadClient(fixture.clientCertFile, fixture.clientKeyFile, fixture.caFile, "localhost"); err != nil {
		t.Fatalf("contained atomic mount links rejected: %v", err)
	}

	outside := filepath.Join(t.TempDir(), "outside.pem")
	if err := os.WriteFile(outside, []byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(directory, "bad.pem")
	if err := os.Symlink(outside, bad); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := resolveStablePEMPath(bad); err == nil {
		t.Fatal("arbitrary symbolic link accepted")
	}
}
