package controlplane

import (
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/storage/postgres"
)

func testWorkloadCertificate(t *testing.T, spiffeID string, now time.Time) (*x509.Certificate, WorkloadIdentity) {
	t.Helper()
	identityURL, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{Raw: []byte("unique-certificate-der-" + spiffeID), URIs: []*url.URL{identityURL},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	fingerprint := sha512.Sum384(certificate.Raw)
	return certificate, WorkloadIdentity{SPIFFEID: spiffeID, CertificateSHA384Hex: hex.EncodeToString(fingerprint[:])}
}

func TestMTLSWorkloadAuthenticatorBindsExactCertificateAndSPIFFEIdentity(t *testing.T) {
	now := time.Date(2026, time.August, 14, 18, 0, 0, 0, time.UTC)
	spiffeID := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	certificate, identity := testWorkloadCertificate(t, spiffeID, now)
	rotationCertificate, rotationIdentity := testWorkloadCertificate(t, spiffeID, now)
	rotationCertificate.Raw = append(rotationCertificate.Raw, []byte("-rotation")...)
	rotationFingerprint := sha512.Sum384(rotationCertificate.Raw)
	rotationIdentity.CertificateSHA384Hex = hex.EncodeToString(rotationFingerprint[:])
	authenticator, err := NewMTLSWorkloadAuthenticator("pqcscan.test", []WorkloadIdentity{identity, rotationIdentity}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	state := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	principal, err := authenticator.AuthenticateWorkload(t.Context(), state)
	if err != nil || principal.OrganizationID != "org-001" || principal.Subject != "runner-001" || principal.Type != PrincipalRunner || !principal.HasRole(RoleRunner) {
		t.Fatalf("principal=%+v error=%v", principal, err)
	}
	principal.Roles[0] = RoleOrganizationAdmin
	again, err := authenticator.AuthenticateWorkload(t.Context(), state)
	if err != nil || !again.HasRole(RoleRunner) || again.HasRole(RoleOrganizationAdmin) {
		t.Fatalf("caller mutated enrolled identity: principal=%+v error=%v", again, err)
	}
	rotationState := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{rotationCertificate}, VerifiedChains: [][]*x509.Certificate{{rotationCertificate}}}
	rotated, err := authenticator.AuthenticateWorkload(t.Context(), rotationState)
	if err != nil || rotated.OrganizationID != "org-001" || rotated.Subject != "runner-001" || !rotated.HasRole(RoleRunner) {
		t.Fatalf("rotation-overlap principal=%+v error=%v", rotated, err)
	}
}

func TestMTLSWorkloadAuthenticatorDerivesDiscoveryControllerAuthority(t *testing.T) {
	now := time.Date(2026, time.August, 16, 2, 0, 0, 0, time.UTC)
	certificate, identity := testWorkloadCertificate(t, "spiffe://pqcscan.test/organizations/org-001/discovery-controllers/controller-001", now)
	authenticator, err := NewMTLSWorkloadAuthenticator("pqcscan.test", []WorkloadIdentity{identity}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	state := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	principal, err := authenticator.AuthenticateWorkload(t.Context(), state)
	if err != nil || principal.OrganizationID != "org-001" || principal.Subject != "controller-001" ||
		principal.Type != PrincipalDiscoveryController || !principal.HasRole(RoleDiscoveryController) {
		t.Fatalf("principal=%+v error=%v", principal, err)
	}
}

func TestMTLSWorkloadAuthenticatorDerivesRepositoryCollectorAuthority(t *testing.T) {
	now := time.Date(2026, time.August, 16, 2, 0, 0, 0, time.UTC)
	certificate, identity := testWorkloadCertificate(t, "spiffe://pqcscan.test/organizations/org-001/repository-collectors/collector-001", now)
	authenticator, err := NewMTLSWorkloadAuthenticator("pqcscan.test", []WorkloadIdentity{identity}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	state := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	principal, err := authenticator.AuthenticateWorkload(t.Context(), state)
	if err != nil || principal.OrganizationID != "org-001" || principal.Subject != "collector-001" ||
		principal.Type != PrincipalRepositoryCollector || !principal.HasRole(RoleRepositoryCollector) {
		t.Fatalf("principal=%+v error=%v", principal, err)
	}
}

func TestMTLSWorkloadAuthenticatorRejectsUntrustedOrAmbiguousCertificates(t *testing.T) {
	now := time.Date(2026, time.August, 14, 18, 0, 0, 0, time.UTC)
	spiffeID := "spiffe://pqcscan.test/organizations/org-001/credential-brokers/broker-001"
	certificate, identity := testWorkloadCertificate(t, spiffeID, now)
	authenticator, err := NewMTLSWorkloadAuthenticator("pqcscan.test", []WorkloadIdentity{identity}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	valid := func() *x509.Certificate {
		copy := *certificate
		copy.URIs = append([]*url.URL(nil), certificate.URIs...)
		copy.ExtKeyUsage = append([]x509.ExtKeyUsage(nil), certificate.ExtKeyUsage...)
		return &copy
	}
	tests := map[string]func() *tls.ConnectionState{
		"TLS 1.2": func() *tls.ConnectionState {
			leaf := valid()
			return &tls.ConnectionState{Version: tls.VersionTLS12, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		},
		"unverified": func() *tls.ConnectionState {
			return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{valid()}}
		},
		"wrong fingerprint": func() *tls.ConnectionState {
			leaf := valid()
			leaf.Raw = []byte("different")
			return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		},
		"extra SAN": func() *tls.ConnectionState {
			leaf := valid()
			leaf.DNSNames = []string{"unexpected.example"}
			return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		},
		"server usage": func() *tls.ConnectionState {
			leaf := valid()
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		},
		"over-broad usage": func() *tls.ConnectionState {
			leaf := valid()
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
			return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		},
		"expired": func() *tls.ConnectionState {
			leaf := valid()
			leaf.NotAfter = now
			return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		},
	}
	for name, state := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := authenticator.AuthenticateWorkload(t.Context(), state()); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("unsafe certificate error=%v", err)
			}
		})
	}
}

func TestMTLSWorkloadConfigurationRejectsPrivilegeAndIdentityAmbiguity(t *testing.T) {
	now := time.Now().UTC()
	_, runner := testWorkloadCertificate(t, "spiffe://pqcscan.test/organizations/org-001/runners/runner-001", now)
	for name, test := range map[string]struct {
		trustDomain string
		identities  []WorkloadIdentity
	}{
		"uppercase trust":  {"PQCScan.test", []WorkloadIdentity{runner}},
		"empty label":      {"pqcscan..test", []WorkloadIdentity{runner}},
		"leading hyphen":   {"-pqcscan.test", []WorkloadIdentity{runner}},
		"trailing hyphen":  {"pqcscan-.test", []WorkloadIdentity{runner}},
		"user workload":    {"pqcscan.test", []WorkloadIdentity{{SPIFFEID: "spiffe://pqcscan.test/organizations/org-001/users/user-001", CertificateSHA384Hex: runner.CertificateSHA384Hex}}},
		"unknown trust":    {"other.test", []WorkloadIdentity{runner}},
		"duplicate":        {"pqcscan.test", []WorkloadIdentity{runner, runner}},
		"uppercase digest": {"pqcscan.test", []WorkloadIdentity{{SPIFFEID: runner.SPIFFEID, CertificateSHA384Hex: strings.ToUpper(runner.CertificateSHA384Hex)}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewMTLSWorkloadAuthenticator(test.trustDomain, test.identities, time.Now); err == nil {
				t.Fatal("unsafe workload identity configuration accepted")
			}
		})
	}
}

func TestServerRequiresMTLSForWorkloadsWhenAdapterIsEnabled(t *testing.T) {
	now := time.Date(2026, time.August, 14, 18, 0, 0, 0, time.UTC)
	certificate, identity := testWorkloadCertificate(t, "spiffe://pqcscan.test/organizations/org-001/runners/runner-001", now)
	workloads, err := NewMTLSWorkloadAuthenticator("pqcscan.test", []WorkloadIdentity{identity}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	adminToken := strings.Repeat("a", 32)
	static, err := NewStaticAuthenticator([]StaticCredential{{Token: adminToken, Principal: Principal{
		OrganizationID: "org-001", Subject: "user-001", Type: PrincipalUser, Roles: []string{RoleOrganizationAdmin}}}})
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{asset: testAsset(), leaseErr: postgres.ErrNoJobAvailable}
	server, err := NewServer(Config{Authenticator: static, WorkloadAuthenticator: workloads, Store: store, Clock: func() time.Time { return now },
		Compatibility: execution.CompatibilityPolicy{ResultSchemaVersions: []string{execution.ResultSchemaVersion},
			ReportSchemaVersions: []string{"1.4.0"}, RunnerVersions: []string{"0.24.0"}, MaxClockSkew: 30 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"runner_version":"0.24.0","execution_mode":"managed","signature_profile":"ML-DSA-65+Ed25519-v1","signers":[{"key_id":"ml-001","algorithm":"ML-DSA-65"},{"key_id":"ed-001","algorithm":"Ed25519"}],"ttl_seconds":300}`
	request := httptest.NewRequest(http.MethodPost, "/v1/runner/leases", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("mTLS runner status=%d body=%s", response.Code, response.Body.String())
	}
	for name, configure := range map[string]func(*http.Request){
		"no certificate":      func(request *http.Request) { request.TLS = nil },
		"bearer substitution": func(request *http.Request) { request.Header.Set("Authorization", "Bearer "+strings.Repeat("r", 32)) },
		"mixed authority":     func(request *http.Request) { request.Header.Set("Authorization", "Bearer "+adminToken) },
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/v1/runner/leases", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}}}
			configure(request)
			response := httptest.NewRecorder()
			server.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
}
