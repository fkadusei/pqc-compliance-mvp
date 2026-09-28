package quantumevidence

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	cryptotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
	tlsscanner "github.com/example/pqcscan/internal/scanner/tls"
)

func TestRealLocalTLSHandshakeProvidesOnlyScopedPositiveEvidence(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	clientConnection, serverConnection := net.Pipe()
	defer clientConnection.Close()
	defer serverConnection.Close()
	serverDone := make(chan error, 1)
	go func() {
		server := cryptotls.Server(serverConnection, &cryptotls.Config{Certificates: []cryptotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: cryptotls.VersionTLS13, CurvePreferences: []cryptotls.CurveID{cryptotls.X25519MLKEM768}})
		defer server.Close()
		serverDone <- server.Handshake()
	}()
	probe := tlsscanner.Scanner{RootCAs: roots, AllowNonPublic: true, LookupIP: func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}, DialContext: func(context.Context, string, string) (net.Conn, error) { return clientConnection, nil }}
	scanEngine, err := engine.New("test", engine.Dependencies{Now: time.Now, TLSScanner: probe})
	if err != nil {
		t.Fatal(err)
	}
	report, err := scanEngine.ScanTLS(t.Context(), engine.TLSRequest{Target: scanner.Target{Endpoint: "localhost:443", ServerName: "localhost", AllowHosts: []string{"localhost"}, Timeout: 5 * time.Second}, Asset: model.Asset{ID: "tls-fixture", Name: "TLS fixture", Type: "tls-endpoint"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	result, err := AnalyzeReport(t.Context(), body)
	if err != nil || result.Obligations[0].State != "OBSERVED_SCOPED" || result.Obligations[1].State != "KNOWN_CLASSICAL_DEPENDENCY" || result.ReportedPQCStatus != model.Red || result.WholeAssetApproval != "NOT_GRANTED" {
		t.Fatal("real TLS negotiation was promoted beyond its scope", err, result)
	}
}
