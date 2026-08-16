package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/controlplane"
)

func TestRenderPublishesExactDeterministicOverlapRegistry(t *testing.T) {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	spiffeID := "spiffe://pqcscan.test/organizations/org-001/discovery-controllers/controller-001"
	first := writeClientCertificate(t, directory, "first.pem", spiffeID, now, x509.ExtKeyUsageClientAuth)
	second := writeClientCertificate(t, directory, "second.pem", spiffeID, now, x509.ExtKeyUsageClientAuth)
	plan := Plan{SchemaVersion: PlanSchemaVersion, TrustDomain: "pqcscan.test", Entries: []PlanEntry{{
		SPIFFEID: spiffeID, CertificateFiles: []string{second, first}}}}
	body, err := Render(t.Context(), plan, now)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		SchemaVersion string                          `json:"schema_version"`
		TrustDomain   string                          `json:"trust_domain"`
		Identities    []controlplane.WorkloadIdentity `json:"identities"`
	}
	if err := json.Unmarshal(body, &document); err != nil || document.SchemaVersion != controlplane.WorkloadIdentitySchemaVersion ||
		document.TrustDomain != "pqcscan.test" || len(document.Identities) != 2 ||
		document.Identities[0].SPIFFEID != spiffeID || document.Identities[0].CertificateSHA384Hex >= document.Identities[1].CertificateSHA384Hex {
		t.Fatalf("registry=%s error=%v", body, err)
	}
	output := filepath.Join(directory, "registry.json")
	if err := Publish(output, body); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode=%v error=%v", info.Mode().Perm(), err)
	}
	loaded, err := (controlplane.FileWorkloadIdentitySource{Path: output}).LoadWorkloadIdentities(t.Context())
	if err != nil || len(loaded.Identities) != 2 {
		t.Fatalf("loaded=%+v error=%v", loaded, err)
	}
}

func TestRenderFailsClosedOnUngovernedOrUnsafeCertificateContent(t *testing.T) {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	expected := "spiffe://pqcscan.test/organizations/org-001/repository-collectors/collector-001"
	wrongRole := writeClientCertificate(t, directory, "wrong.pem", "spiffe://pqcscan.test/organizations/org-001/discovery-controllers/controller-001", now, x509.ExtKeyUsageClientAuth)
	wrongPurpose := writeClientCertificate(t, directory, "server.pem", expected, now, x509.ExtKeyUsageServerAuth)
	privateCanary := filepath.Join(directory, "private.pem")
	if err := os.WriteFile(privateCanary, []byte("-----BEGIN PRIVATE KEY-----\nPRIVATE-CANARY\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"role substitution": wrongRole, "wrong purpose": wrongPurpose, "private key": privateCanary} {
		t.Run(name, func(t *testing.T) {
			plan := Plan{SchemaVersion: PlanSchemaVersion, TrustDomain: "pqcscan.test", Entries: []PlanEntry{{SPIFFEID: expected, CertificateFiles: []string{path}}}}
			_, err := Render(t.Context(), plan, now)
			if err == nil || strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "PRIVATE-CANARY") {
				t.Fatalf("unsafe error=%v", err)
			}
		})
	}
}

func TestRenderRejectsDuplicateIdentityThatBypassesOverlapBound(t *testing.T) {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	spiffeID := "spiffe://pqcscan.test/organizations/org-001/discovery-controllers/controller-001"
	first := writeClientCertificate(t, directory, "first.pem", spiffeID, now, x509.ExtKeyUsageClientAuth)
	second := writeClientCertificate(t, directory, "second.pem", spiffeID, now, x509.ExtKeyUsageClientAuth)
	plan := Plan{SchemaVersion: PlanSchemaVersion, TrustDomain: "pqcscan.test", Entries: []PlanEntry{
		{SPIFFEID: spiffeID, CertificateFiles: []string{first}},
		{SPIFFEID: spiffeID, CertificateFiles: []string{second}},
	}}
	if _, err := Render(t.Context(), plan, now); err == nil {
		t.Fatal("duplicate identity bypassed overlap bound")
	}
}

func TestLoadPlanAndPublishRejectMutableOrSubstitutableInputs(t *testing.T) {
	directory := t.TempDir()
	planPath := filepath.Join(directory, "plan.json")
	if err := os.WriteFile(planPath, []byte(`{"schema_version":"1.0.0","trust_domain":"pqcscan.test","entries":[]}`), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(planPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(t.Context(), planPath); err == nil {
		t.Fatal("group-writable plan accepted")
	}
	outputTarget := filepath.Join(directory, "target.json")
	if err := os.WriteFile(outputTarget, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	outputLink := filepath.Join(directory, "registry.json")
	if err := os.Symlink(outputTarget, outputLink); err != nil {
		t.Fatal(err)
	}
	if err := Publish(outputLink, []byte("{}\n")); err == nil {
		t.Fatal("symlink output accepted")
	}
}

func TestRenderAcceptsOnlyContainedCSIAtomicCertificateLink(t *testing.T) {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	mount := t.TempDir()
	version := filepath.Join(mount, "..2026_08_16")
	if err := os.Mkdir(version, 0o700); err != nil {
		t.Fatal(err)
	}
	spiffeID := "spiffe://pqcscan.test/organizations/org-001/credential-brokers/broker-001"
	certificate := writeClientCertificate(t, version, "tls.crt", spiffeID, now, x509.ExtKeyUsageClientAuth)
	if err := os.Symlink(filepath.Base(version), filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(mount, "tls.crt")
	if err := os.Symlink(filepath.Join("..data", "tls.crt"), link); err != nil {
		t.Fatal(err)
	}
	plan := Plan{SchemaVersion: PlanSchemaVersion, TrustDomain: "pqcscan.test", Entries: []PlanEntry{{SPIFFEID: spiffeID, CertificateFiles: []string{link}}}}
	if _, err := Render(t.Context(), plan, now); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "tls.crt")
	if err := os.Rename(certificate, outside); err != nil {
		t.Fatal(err)
	}
	if _, err := Render(t.Context(), plan, now); err == nil {
		t.Fatal("escaping or broken atomic link accepted")
	}
}

func writeClientCertificate(t *testing.T, directory, name, spiffeID string, now time.Time, usage x509.ExtKeyUsage) string {
	t.Helper()
	parsed, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "pqcscan-test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), URIs: []*url.URL{parsed},
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRenderHonorsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Render(ctx, Plan{SchemaVersion: PlanSchemaVersion}, time.Now()); err == nil {
		t.Fatal("cancelled projection accepted")
	}
}
