package enrollment

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/controlplane"
)

type trustProjectionFixture struct {
	root       string
	source     string
	planPath   string
	enrollment string
	crl        string
	state      string
	plan       TrustProjectionPlan
	now        time.Time
	ca         *x509.Certificate
	caKey      *ecdsa.PrivateKey
}

func newTrustProjectionFixture(t *testing.T, requireCRL bool) *trustProjectionFixture {
	t.Helper()
	root := t.TempDir()
	sourceRoot := filepath.Join(root, "source")
	outputRoot := filepath.Join(root, "output")
	if err := os.Mkdir(sourceRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outputRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(sourceRoot, "broker-trust-bundle.json")
	plan := TrustProjectionPlan{SchemaVersion: TrustProjectionPlanSchemaVersion, SourceBundleFile: source,
		EnrollmentOutputFile: filepath.Join(outputRoot, "workload-identities.json"),
		StateFile:            filepath.Join(outputRoot, "projection-state.json"), ExpectedTrustDomain: "pqcscan.example",
		ExpectedOrganizationID: "example-org", MinimumGeneration: 1, RequireCRL: requireCRL, MaxStalenessSeconds: 60}
	if requireCRL {
		plan.CRLOutputFile = filepath.Join(outputRoot, "client-ca.crl.pem")
	}
	planBody, _ := json.Marshal(plan)
	planPath := filepath.Join(root, "plan.json")
	if err := os.WriteFile(planPath, append(planBody, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.August, 25, 20, 0, 0, 0, time.UTC)
	ca, key := trustProjectionCA(t, now)
	return &trustProjectionFixture{root: root, source: source, planPath: planPath, enrollment: plan.EnrollmentOutputFile,
		crl: plan.CRLOutputFile, state: plan.StateFile, plan: plan, now: now, ca: ca, caKey: key}
}

func trustProjectionCA(t *testing.T, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "PQCScan trust projection test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}

func (fixture *trustProjectionFixture) bundle(t *testing.T, generation, crlNumber int64) BrokerTrustBundle {
	t.Helper()
	bundle := BrokerTrustBundle{SchemaVersion: TrustBundleSchemaVersion, Generation: uint64(generation),
		IssuedAt: fixture.now.Add(-time.Second), ExpiresAt: fixture.now.Add(10 * time.Minute),
		OrganizationID: "example-org", TrustDomain: "pqcscan.example",
		Identities: []controlplane.WorkloadIdentity{{SPIFFEID: "spiffe://pqcscan.example/organizations/example-org/runners/runner-001",
			CertificateSHA384Hex: strings.Repeat("a", 96)}}}
	if fixture.plan.RequireCRL {
		crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(crlNumber),
			ThisUpdate: fixture.now.Add(-time.Minute), NextUpdate: fixture.now.Add(time.Hour)}, fixture.ca, fixture.caKey)
		if err != nil {
			t.Fatal(err)
		}
		bundle.ClientCAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.ca.Raw}))
		bundle.ClientRevocationPEM = string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}))
	}
	return bundle
}

func (fixture *trustProjectionFixture) writeAtomicBundle(t *testing.T, bundle BrokerTrustBundle, generation string) {
	t.Helper()
	root := filepath.Dir(fixture.source)
	directory := filepath.Join(root, "..2026_08_25_"+generation)
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(bundle)
	if err := os.WriteFile(filepath.Join(directory, filepath.Base(fixture.source)), append(body, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
	dataLink := filepath.Join(root, "..data")
	newLink := filepath.Join(root, "..data-new")
	if err := os.Symlink(filepath.Base(directory), newLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newLink, dataLink); err != nil {
		if removeErr := os.Remove(dataLink); removeErr != nil {
			t.Fatal(err)
		}
		if err := os.Rename(newLink, dataLink); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(fixture.source); os.IsNotExist(err) {
		if err := os.Symlink(filepath.Join("..data", filepath.Base(fixture.source)), fixture.source); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTrustProjectorPublishesMonotonicEnrollmentAndCRL(t *testing.T) {
	fixture := newTrustProjectionFixture(t, true)
	fixture.writeAtomicBundle(t, fixture.bundle(t, 1, 1), "one")
	plan, err := LoadTrustProjectionPlan(t.Context(), fixture.planPath)
	if err != nil {
		t.Fatal(err)
	}
	projector, err := NewTrustProjector(plan, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Project(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fixture.enrollment, fixture.crl, fixture.state} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o640 {
			t.Fatalf("unsafe projection output %s", path)
		}
	}
	var document registry
	body, _ := os.ReadFile(fixture.enrollment)
	if json.Unmarshal(body, &document) != nil || len(document.Identities) != 1 || document.TrustDomain != "pqcscan.example" {
		t.Fatal("invalid enrollment projection")
	}
	if _, err := parseOneCRL(mustRead(t, fixture.crl)); err != nil {
		t.Fatal(err)
	}
	fixture.writeAtomicBundle(t, fixture.bundle(t, 2, 2), "two")
	if err := projector.Project(t.Context()); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewTrustProjector(plan, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Project(t.Context()); err != nil {
		t.Fatal("exact current replay after restart failed")
	}
	fixture.writeAtomicBundle(t, fixture.bundle(t, 3, 2), "same-crl-number-changed")
	if err := restarted.Project(t.Context()); err == nil || !IsTerminalTrustProjectionError(err) {
		t.Fatal("changed CRL content reused the current CRL number")
	}
	fixture.writeAtomicBundle(t, fixture.bundle(t, 3, 1), "crl-rollback")
	if err := restarted.Project(t.Context()); err == nil || !IsTerminalTrustProjectionError(err) {
		t.Fatal("higher bundle generation bypassed CRL-number rollback protection")
	}
}

func TestTrustProjectorRejectsRollbackSubstitutionAndRoleConfusion(t *testing.T) {
	fixture := newTrustProjectionFixture(t, false)
	fixture.writeAtomicBundle(t, fixture.bundle(t, 2, 0), "two")
	projector, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now })
	if err != nil || projector.Project(t.Context()) != nil {
		t.Fatal("initial projection failed")
	}
	candidates := []BrokerTrustBundle{
		fixture.bundle(t, 1, 0),
		fixture.bundle(t, 2, 0),
		fixture.bundle(t, 3, 0),
	}
	candidates[1].Identities[0].CertificateSHA384Hex = strings.Repeat("b", 96)
	candidates[2].Identities[0].SPIFFEID = "spiffe://pqcscan.example/organizations/example-org/credential-brokers/broker-001"
	for index, candidate := range candidates {
		fixture.writeAtomicBundle(t, candidate, string(rune('a'+index)))
		err := projector.Project(t.Context())
		if err == nil || !IsTerminalTrustProjectionError(err) {
			t.Fatalf("candidate %d was not terminally rejected", index)
		}
	}
	if err := projector.Withdraw(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(fixture.enrollment); !os.IsNotExist(err) {
		t.Fatal("terminal rejection retained enrollment authority")
	}
}

func TestTrustProjectorBoundsTransientLastKnownGoodAndPersistsFloor(t *testing.T) {
	fixture := newTrustProjectionFixture(t, false)
	fixture.writeAtomicBundle(t, fixture.bundle(t, 4, 0), "four")
	clock := fixture.now
	projector, err := NewTrustProjector(fixture.plan, func() time.Time { return clock })
	if err != nil || projector.Project(t.Context()) != nil {
		t.Fatal("initial projection failed")
	}
	if err := os.Remove(fixture.source); err != nil {
		t.Fatal(err)
	}
	if err := projector.Project(t.Context()); err == nil || IsTerminalTrustProjectionError(err) || !projector.CanRetainLastKnownGood() {
		t.Fatal("transient source loss did not retain bounded last-known-good")
	}
	clock = clock.Add(61 * time.Second)
	if projector.CanRetainLastKnownGood() {
		t.Fatal("stale projection remained authoritative")
	}
	if err := projector.Withdraw(); err != nil {
		t.Fatal(err)
	}
	fixture.writeAtomicBundle(t, fixture.bundle(t, 3, 0), "rollback")
	restarted, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Project(t.Context()); err == nil || !IsTerminalTrustProjectionError(err) {
		t.Fatal("persisted generation floor accepted rollback after restart")
	}
}

func TestTrustProjectorRejectsInvalidCRLAndUntrackedOutput(t *testing.T) {
	fixture := newTrustProjectionFixture(t, true)
	bundle := fixture.bundle(t, 1, 1)
	bundle.ClientRevocationPEM = strings.Replace(bundle.ClientRevocationPEM, "A", "B", 1)
	fixture.writeAtomicBundle(t, bundle, "invalid-crl")
	projector, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := projector.Project(t.Context()); err == nil || !IsTerminalTrustProjectionError(err) {
		t.Fatal("invalid CRL accepted")
	}
	if err := os.WriteFile(fixture.enrollment, []byte("untracked"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now }); err == nil {
		t.Fatal("untracked output accepted")
	}
}

func TestTrustProjectorRefusesTamperedLastKnownGoodOutput(t *testing.T) {
	fixture := newTrustProjectionFixture(t, false)
	fixture.writeAtomicBundle(t, fixture.bundle(t, 1, 0), "one")
	projector, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now })
	if err != nil || projector.Project(t.Context()) != nil {
		t.Fatal("initial projection failed")
	}
	if err := os.WriteFile(fixture.enrollment, []byte("tampered\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if projector.CanRetainLastKnownGood() {
		t.Fatal("tampered projected authority retained as last-known-good")
	}
	if _, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now }); err == nil {
		t.Fatal("restart accepted tampered projected authority")
	}
	if _, err := os.Lstat(fixture.enrollment); !os.IsNotExist(err) {
		t.Fatal("tampered enrollment output was not withdrawn")
	}
}

func TestTrustProjectorWithdrawsOnStateCorruptionAndBundleExpiry(t *testing.T) {
	fixture := newTrustProjectionFixture(t, false)
	bundle := fixture.bundle(t, 1, 0)
	bundle.ExpiresAt = fixture.now.Add(2 * time.Second)
	fixture.writeAtomicBundle(t, bundle, "one")
	clock := fixture.now
	projector, err := NewTrustProjector(fixture.plan, func() time.Time { return clock })
	if err != nil || projector.Project(t.Context()) != nil {
		t.Fatal("initial projection failed")
	}
	if err := os.Remove(fixture.source); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(3 * time.Second)
	if projector.CanRetainLastKnownGood() {
		t.Fatal("projection outlived source bundle expiry")
	}
	fixture.writeAtomicBundle(t, fixture.bundle(t, 2, 0), "two")
	if err := projector.Project(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.state, []byte("corrupt\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now }); err == nil {
		t.Fatal("corrupt state accepted")
	}
	if _, err := os.Lstat(fixture.enrollment); !os.IsNotExist(err) {
		t.Fatal("corrupt state did not withdraw enrollment output")
	}
}

func TestTrustProjectorRejectsExpiredStaleAndExcessOverlapBundles(t *testing.T) {
	fixture := newTrustProjectionFixture(t, false)
	for name, mutate := range map[string]func(*BrokerTrustBundle){
		"expired": func(bundle *BrokerTrustBundle) { bundle.ExpiresAt = fixture.now },
		"stale":   func(bundle *BrokerTrustBundle) { bundle.IssuedAt = fixture.now.Add(-61 * time.Second) },
		"overlap": func(bundle *BrokerTrustBundle) {
			bundle.Identities = append(bundle.Identities,
				controlplane.WorkloadIdentity{SPIFFEID: bundle.Identities[0].SPIFFEID, CertificateSHA384Hex: strings.Repeat("b", 96)},
				controlplane.WorkloadIdentity{SPIFFEID: bundle.Identities[0].SPIFFEID, CertificateSHA384Hex: strings.Repeat("c", 96)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			bundle := fixture.bundle(t, 1, 0)
			mutate(&bundle)
			fixture.writeAtomicBundle(t, bundle, name)
			projector, err := NewTrustProjector(fixture.plan, func() time.Time { return fixture.now })
			if err != nil {
				t.Fatal(err)
			}
			if err := projector.Project(t.Context()); err == nil || !IsTerminalTrustProjectionError(err) {
				t.Fatal("unsafe trust bundle accepted")
			}
		})
	}
}

func TestTrustProjectionPlanRejectsUnsafePathsAndUnknownFields(t *testing.T) {
	fixture := newTrustProjectionFixture(t, false)
	body, _ := os.ReadFile(fixture.planPath)
	var raw map[string]any
	_ = json.Unmarshal(body, &raw)
	raw["unknown"] = true
	changed, _ := json.Marshal(raw)
	if err := os.WriteFile(fixture.planPath, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTrustProjectionPlan(t.Context(), fixture.planPath); err == nil {
		t.Fatal("unknown plan field accepted")
	}
	fixture.plan.EnrollmentOutputFile = fixture.plan.SourceBundleFile
	if _, err := NewTrustProjector(fixture.plan, time.Now); err == nil {
		t.Fatal("overlapping source/output path accepted")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
