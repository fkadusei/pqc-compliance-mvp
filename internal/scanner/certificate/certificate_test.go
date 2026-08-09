package certificate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/scanner"
)

func TestScanPublicPEMCertificate(t *testing.T) {
	dir := t.TempDir()
	der, _ := testCertificate(t)
	path := filepath.Join(dir, "service.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: dir})
	if len(result.Errors) != 0 || len(result.Findings) != 1 || len(result.Components) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	finding := result.Findings[0]
	if finding.Algorithm != "RSA" || finding.Status != "RED" || finding.EvidenceKind != "public-metadata" {
		t.Fatalf("unexpected certificate finding: %+v", finding)
	}
	if !contains(finding.SemanticFacts, "public-key=RSA-2048") || !strings.Contains(finding.Evidence, "CN=fixture.example") {
		t.Fatalf("missing public metadata: %+v", finding)
	}
}

func TestScanDERCertificate(t *testing.T) {
	dir := t.TempDir()
	der, _ := testCertificate(t)
	if err := os.WriteFile(filepath.Join(dir, "service.der"), der, 0o600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: dir})
	if len(result.Findings) != 1 || result.Findings[0].Detector != "x509-parser-v1" {
		t.Fatalf("DER certificate not inventoried: %+v", result)
	}
}

func TestPrivateKeyPEMIsNeverParsedOrReported(t *testing.T) {
	dir := t.TempDir()
	_, key := testCertificate(t)
	keyDER := x509.MarshalPKCS1PrivateKey(key)
	canary := "PQC-PRIVATE-KEY-CANARY-MUST-NOT-LEAK"
	data := append(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER}), []byte(canary)...)
	if err := os.WriteFile(filepath.Join(dir, "secret.pem"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: dir})
	if len(result.Findings) != 0 || len(result.Components) != 0 {
		t.Fatalf("private key became certificate inventory: %+v", result)
	}
	for _, scanErr := range result.Errors {
		if strings.Contains(scanErr.Message, canary) {
			t.Fatal("private-key canary leaked into scanner error")
		}
	}
}

func TestPrivateKeyDERIsNotReportedAsCertificate(t *testing.T) {
	dir := t.TempDir()
	_, key := testCertificate(t)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.der"), keyDER, 0o600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: dir})
	if len(result.Findings) != 0 || len(result.Components) != 0 {
		t.Fatalf("DER private key became certificate inventory: %+v", result)
	}
}

func TestMixedPEMInventoriesOnlyPublicCertificate(t *testing.T) {
	dir := t.TempDir()
	der, key := testCertificate(t)
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})...)
	if err := os.WriteFile(filepath.Join(dir, "bundle.pem"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := (Scanner{}).Scan(context.Background(), scanner.Target{Path: dir})
	if len(result.Findings) != 1 || len(result.Components) != 1 {
		t.Fatalf("expected public certificate only: %+v", result)
	}
}

func testCertificate(t *testing.T) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	template := x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "fixture.example"},
		Issuer: pkix.Name{CommonName: "Fixture CA"}, NotBefore: now, NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
