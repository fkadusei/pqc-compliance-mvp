package tls

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	cryptotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/scanner"
)

func TestRequiresExactAllowlistBeforeNetworkAccess(t *testing.T) {
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Endpoint: "example.com:443", AllowHosts: []string{"other.example"}})
	if len(result.Errors) != 1 || result.Errors[0].Message != "endpoint host is not present in the exact allowlist" {
		t.Fatalf("allowlist was not enforced: %+v", result)
	}
}

func TestRetriesApprovedAddressesWithinDeadline(t *testing.T) {
	clientConnection, serverConnection := net.Pipe()
	defer serverConnection.Close()
	var attempts []string
	connection, err := dialApproved(context.Background(), func(_ context.Context, _, address string) (net.Conn, error) {
		attempts = append(attempts, address)
		if len(attempts) == 1 {
			return nil, errors.New("first address unavailable")
		}
		return clientConnection, nil
	}, []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("8.8.4.4")}, "443")
	if err != nil || connection == nil || len(attempts) != 2 {
		t.Fatalf("approved addresses were not retried: attempts=%v err=%v", attempts, err)
	}
	connection.Close()
}

func TestRejectsNonPublicAddress(t *testing.T) {
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Endpoint: "127.0.0.1:443", AllowHosts: []string{"127.0.0.1"}})
	if len(result.Errors) != 1 || result.Errors[0].Message != "resolved address is non-public or reserved and prohibited" {
		t.Fatalf("non-public address was not rejected: %+v", result)
	}
}

func TestPublicIPClassification(t *testing.T) {
	tests := map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true,
		"127.0.0.1": false, "10.1.2.3": false, "100.64.1.2": false,
		"169.254.1.1": false, "192.0.2.1": false, "198.51.100.1": false,
		"203.0.113.1": false, "::1": false, "fc00::1": false, "2001:db8::1": false,
	}
	for value, expected := range tests {
		if got := publicIP(net.ParseIP(value)); got != expected {
			t.Errorf("publicIP(%s)=%v, want %v", value, got, expected)
		}
	}
}

func TestExplicitTLSProbeInventoriesNegotiationAndCertificate(t *testing.T) {
	serverCertificate, roots := localCertificate(t)
	clientConnection, serverConnection := net.Pipe()
	done := make(chan error, 1)
	go func() {
		server := cryptotls.Server(serverConnection, &cryptotls.Config{Certificates: []cryptotls.Certificate{serverCertificate}, MinVersion: cryptotls.VersionTLS12})
		defer server.Close()
		done <- server.Handshake()
	}()

	probe := Scanner{
		RootCAs: roots, AllowNonPublic: true,
		LookupIP: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) { return clientConnection, nil },
	}
	result := probe.Scan(context.Background(), scanner.Target{
		Endpoint: "127.0.0.1:443", ServerName: "localhost", AllowHosts: []string{"127.0.0.1"}, Timeout: 2 * time.Second,
	})
	if len(result.Errors) != 0 || len(result.Findings) != 3 || len(result.Components) != 1 {
		t.Fatalf("unexpected TLS inventory: %+v", result)
	}
	if result.Findings[2].Algorithm != "RSA" || !contains(result.Findings[2].SemanticFacts, "chain-position=0") || !contains(result.Findings[2].SemanticFacts, "certificate-role=leaf") || !containsPrefix(result.Findings[2].SemanticFacts, "not-after=") || !containsPrefix(result.Findings[2].SemanticFacts, "key-usage=") {
		t.Fatalf("missing TLS certificate facts: %+v", result.Findings)
	}
	if result.Findings[0].RuleID != "tls-protocol" || result.Findings[1].RuleID != "tls-key-exchange" {
		t.Fatalf("missing negotiated key exchange: %+v", result.Findings)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func containsPrefix(values []string, prefix string) bool {
	for _, value := range values {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func TestTLSProtocolFindingPreservesVersionForPolicy(t *testing.T) {
	legacy := tlsProtocolFinding("example.com:443", cryptotls.VersionTLS10)
	current := tlsProtocolFinding("example.com:443", cryptotls.VersionTLS13)
	if legacy.Algorithm != "TLS 1.0" || !contains(legacy.SemanticFacts, "negotiated-protocol=TLS 1.0") {
		t.Fatalf("legacy protocol evidence was lost: %+v", legacy)
	}
	if current.Algorithm != "TLS 1.3" || current.QuantumRisk || current.Status != "GREEN" {
		t.Fatalf("current protocol evidence is invalid: %+v", current)
	}
}

func TestHybridKeyExchangeFindingIsPostQuantum(t *testing.T) {
	finding := keyExchangeFinding("example.com:443", cryptotls.X25519MLKEM768)
	if finding.Category != "post-quantum" || finding.Status != "GREEN" || finding.QuantumRisk {
		t.Fatalf("hybrid group was not classified as PQC: %+v", finding)
	}
}

func localCertificate(t *testing.T) (cryptotls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Hour)
	template := x509.Certificate{SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "localhost"}, Issuer: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: now, NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate, err := cryptotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	return certificate, roots
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
