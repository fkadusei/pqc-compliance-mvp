package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadVaultWebhookSecretsBuildsStrictCertAuthenticatedResolver(t *testing.T) {
	directory := t.TempDir()
	certificatePath, keyPath, caPath := writeVaultClientIdentity(t, directory)
	configPath := filepath.Join(directory, "vault-webhook.json")
	body := vaultConfigJSON(certificatePath, keyPath, caPath)
	if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	resolver, err := loadVaultWebhookSecrets(configPath)
	if err != nil {
		t.Fatal(err)
	}
	resolver.Destroy()
}

func TestLoadVaultWebhookSecretsRejectsOpenOrSecretBearingConfiguration(t *testing.T) {
	directory := t.TempDir()
	certificatePath, keyPath, caPath := writeVaultClientIdentity(t, directory)
	valid := vaultConfigJSON(certificatePath, keyPath, caPath)
	for name, body := range map[string]string{
		"inline token": strings.Replace(valid, `"role":"pqcscan-api"`, `"role":"pqcscan-api","token":"SECRET-CANARY"`, 1),
		"plaintext":    strings.Replace(valid, "https://vault.example", "http://127.0.0.1:8200", 1),
		"unknown":      strings.Replace(valid, `"schema_version":"1.0.0"`, `"schema_version":"1.0.0","unknown":true`, 1),
		"path escape":  strings.Replace(valid, `"path":"github/main"`, `"path":"github/../admin"`, 1),
		"weak bounds":  strings.Replace(valid, `"request_timeout_seconds":2`, `"request_timeout_seconds":0`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(directory, name+".json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if resolver, err := loadVaultWebhookSecrets(path); err == nil {
				resolver.Destroy()
				t.Fatal("unsafe Vault webhook configuration accepted")
			} else if strings.Contains(err.Error(), "CANARY") {
				t.Fatal("configuration error exposed secret canary")
			}
		})
	}
}

func vaultConfigJSON(certificatePath, keyPath, caPath string) string {
	return `{"schema_version":"1.0.0","base_url":"https://vault.example","auth_mount":"pqcscan-cert","role":"pqcscan-api",` +
		`"request_timeout_seconds":2,"maximum_response_bytes":65536,"token_refresh_before_seconds":30,` +
		`"tls":{"certificate_file":"` + certificatePath + `","private_key_file":"` + keyPath + `","server_ca_file":"` + caPath +
		`","server_name":"vault.example","expected_spiffe_id":"spiffe://pqcscan.example/organizations/service-traffic-org/apis/api-001",` +
		`"reload_interval_seconds":30,"refresh_before_seconds":300,"maximum_staleness_seconds":120},` +
		`"mappings":[{"reference":"vaultkvv2://github-main/v7","mount":"secret","path":"github/main","field":"secret_base64","version":7}]}`
}

func writeVaultClientIdentity(t *testing.T, directory string) (string, string, string) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Vault Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SignatureAlgorithm: x509.ECDSAWithSHA384}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spiffeID, _ := url.Parse("spiffe://pqcscan.example/organizations/service-traffic-org/apis/api-001")
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{spiffeID}, SignatureAlgorithm: x509.ECDSAWithSHA384}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(directory, "client.crt")
	keyPath := filepath.Join(directory, "client.key")
	caPath := filepath.Join(directory, "ca.crt")
	if err := os.WriteFile(certificatePath, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, keyPath, caPath
}
