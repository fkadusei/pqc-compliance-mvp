package scanquality

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/scanner/certificate"
	tlscollector "github.com/example/pqcscan/internal/scanner/tls"
	"github.com/example/pqcscan/internal/suppression"
)

// Only public DER crosses the collector boundary. The ephemeral signer stays in
// memory for the synthetic issuer/server; no private PEM or key file is created.
func transportIdentity(t *testing.T, bits int) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	var signer crypto.Signer
	var err error
	if bits == 0 {
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		signer, err = rsa.GenerateKey(rand.Reader, bits)
	}
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture.invalid"}, DNSNames: []string{"fixture.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer, Leaf: public}, public
}

func TestPublicCertificateParameterGroundTruth(t *testing.T) {
	for _, bits := range []int{1024, 2048, 0} {
		t.Run(map[int]string{1024: "RSA1024", 2048: "RSA2048", 0: "P256"}[bits], func(t *testing.T) {
			_, public := transportIdentity(t, bits)
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "public.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: public.Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			e, err := engine.New("quality-test", engine.Dependencies{Now: time.Now, RepositoryScanners: []scanner.Scanner{certificate.Scanner{}}, LoadSuppressions: suppression.NoTargetSuppressions})
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanRepository(t.Context(), engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: "certificate-fixture", Name: "Fixture", Type: "repository"}})
			if err != nil || len(r.Errors) != 0 || len(r.Findings) != 1 || r.Coverage.CertificatesAnalyzed != 1 {
				t.Fatal("public certificate inventory failed")
			}
			f := r.Findings[0]
			if f.RuleID != "x509-public-key" || f.EvidenceKind != "public-metadata" || f.Parameters == nil || r.Status == model.Green {
				t.Fatal("certificate evidence overstated or untyped")
			}
			if bits > 0 {
				if f.Algorithm != "RSA" || f.Parameters.KeySizeBits != bits {
					t.Fatal("RSA key size mismatch")
				}
			} else {
				if f.Algorithm != "ECC" || f.Parameters.Curve != "P-256" {
					t.Fatal("ECC curve mismatch")
				}
			}
		})
	}
}

func TestTLSGroundTruthAndTrustFailure(t *testing.T) {
	identity, public := transportIdentity(t, 2048)
	for _, tc := range []struct {
		name       string
		curve      tls.CurveID
		trusted    bool
		serverName string
		hybrid     bool
	}{
		{"classical", tls.X25519, true, "fixture.invalid", false},
		{"hybrid", tls.X25519MLKEM768, true, "fixture.invalid", true},
		{"untrusted", tls.X25519, false, "fixture.invalid", false},
		{"wrong-name", tls.X25519, true, "other.invalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				conn := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tc.curve}})
				_ = conn.HandshakeContext(ctx)
			}()
			roots := x509.NewCertPool()
			if tc.trusted {
				roots.AddCert(public)
			}
			probe := tlscollector.Scanner{RootCAs: roots, AllowNonPublic: true, LookupIP: func(context.Context, string, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("192.0.2.1")}, nil
			}, DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
			e, err := engine.New("quality-test", engine.Dependencies{Now: time.Now, TLSScanner: probe})
			if err != nil {
				t.Fatal(err)
			}
			r, err := e.ScanTLS(ctx, engine.TLSRequest{Target: scanner.Target{Endpoint: "fixture.invalid:443", ServerName: tc.serverName, AllowHosts: []string{"fixture.invalid"}, Timeout: 2 * time.Second}, Asset: model.Asset{ID: "tls-fixture", Name: "Fixture", Type: "tls-endpoint"}})
			cancel()
			client.Close()
			server.Close()
			<-serverDone
			if err != nil {
				t.Fatal(err)
			}
			if !tc.trusted || tc.serverName != "fixture.invalid" {
				if len(r.Errors) == 0 || len(r.Findings) != 0 || r.Coverage.Complete() || r.Status == model.Green {
					t.Fatal("unverified TLS became usable evidence")
				}
				return
			}
			wantOverall := model.Red
			if tc.hybrid {
				wantOverall = model.Red
			}
			if len(r.Errors) != 0 || len(r.Findings) != 3 || r.Status != wantOverall {
				t.Fatal("TLS evidence or aggregate posture mismatch")
			}
			byRule := map[string]model.Finding{}
			for _, f := range r.Findings {
				byRule[f.RuleID] = f
			}
			protocol, group, cert := byRule["tls-protocol"], byRule["tls-key-exchange"], byRule["tls-peer-certificate"]
			if protocol.Algorithm != "TLS 1.3" || cert.Algorithm != "RSA" || cert.Parameters == nil || cert.Parameters.KeySizeBits != 2048 || cert.Status != model.Red {
				t.Fatal("protocol/certificate parameters lost")
			}
			want := model.Red
			if tc.hybrid {
				want = model.Gray
			}
			if group.Status != want {
				t.Fatal("key establishment conflated with certificate authentication")
			}
		})
	}
}
