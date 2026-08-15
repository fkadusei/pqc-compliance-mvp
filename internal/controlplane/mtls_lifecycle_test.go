package controlplane

import (
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"
)

type workloadLifecycleClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *workloadLifecycleClock) Time() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *workloadLifecycleClock) Advance(duration time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(duration)
	c.mu.Unlock()
}

type mutableWorkloadIdentitySource struct {
	mu       sync.Mutex
	snapshot WorkloadIdentitySnapshot
	err      error
	loads    int
}

func (s *mutableWorkloadIdentitySource) LoadWorkloadIdentities(context.Context) (WorkloadIdentitySnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	if s.err != nil {
		return WorkloadIdentitySnapshot{}, s.err
	}
	return WorkloadIdentitySnapshot{TrustDomain: s.snapshot.TrustDomain,
		Identities: append([]WorkloadIdentity(nil), s.snapshot.Identities...)}, nil
}

func (s *mutableWorkloadIdentitySource) Set(snapshot WorkloadIdentitySnapshot, err error) {
	s.mu.Lock()
	s.snapshot, s.err = snapshot, err
	s.mu.Unlock()
}

func workloadTLSState(certificate *x509.Certificate) *tls.ConnectionState {
	return &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{certificate},
		VerifiedChains: [][]*x509.Certificate{{certificate}}}
}

func TestWorkloadIdentityLifecycleSupportsOverlapAndRevocationWithoutRestart(t *testing.T) {
	now := time.Date(2026, time.August, 14, 18, 0, 0, 0, time.UTC)
	clock := &workloadLifecycleClock{now: now}
	spiffeID := "spiffe://pqcscan.test/organizations/org-001/runners/runner-001"
	oldCertificate, oldIdentity := testWorkloadCertificate(t, spiffeID, now)
	newCertificate, newIdentity := testWorkloadCertificate(t, spiffeID, now)
	newCertificate.Raw = append(newCertificate.Raw, []byte("-renewed")...)
	renewedFingerprint := sha512.Sum384(newCertificate.Raw)
	newIdentity.CertificateSHA384Hex = hex.EncodeToString(renewedFingerprint[:])
	source := &mutableWorkloadIdentitySource{snapshot: WorkloadIdentitySnapshot{
		TrustDomain: "pqcscan.test", Identities: []WorkloadIdentity{oldIdentity}}}
	authenticator, err := NewRefreshingMTLSWorkloadAuthenticator(t.Context(), source,
		WorkloadIdentityLifecycleConfig{ReloadInterval: time.Second, MaxStaleness: 5 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	assertAuthenticated := func(certificate *x509.Certificate) {
		t.Helper()
		principal, err := authenticator.AuthenticateWorkload(t.Context(), workloadTLSState(certificate))
		if err != nil || principal.OrganizationID != "org-001" || principal.Subject != "runner-001" {
			t.Fatalf("principal=%+v error=%v", principal, err)
		}
	}
	assertRejected := func(certificate *x509.Certificate) {
		t.Helper()
		if _, err := authenticator.AuthenticateWorkload(t.Context(), workloadTLSState(certificate)); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("revoked certificate accepted: %v", err)
		}
	}
	assertAuthenticated(oldCertificate)
	source.Set(WorkloadIdentitySnapshot{TrustDomain: "pqcscan.test",
		Identities: []WorkloadIdentity{oldIdentity, newIdentity}}, nil)
	if err := authenticator.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertAuthenticated(oldCertificate)
	assertAuthenticated(newCertificate)
	source.Set(WorkloadIdentitySnapshot{TrustDomain: "pqcscan.test", Identities: []WorkloadIdentity{newIdentity}}, nil)
	if err := authenticator.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertRejected(oldCertificate)
	assertAuthenticated(newCertificate)
	source.Set(WorkloadIdentitySnapshot{TrustDomain: "pqcscan.test"}, nil)
	if err := authenticator.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertRejected(newCertificate)
}

func TestWorkloadIdentityLifecyclePreservesValidSnapshotAndFailsClosedWhenStale(t *testing.T) {
	now := time.Date(2026, time.August, 14, 18, 0, 0, 0, time.UTC)
	clock := &workloadLifecycleClock{now: now}
	spiffeID := "spiffe://pqcscan.test/organizations/org-001/credential-brokers/broker-001"
	certificate, identity := testWorkloadCertificate(t, spiffeID, now)
	source := &mutableWorkloadIdentitySource{snapshot: WorkloadIdentitySnapshot{
		TrustDomain: "pqcscan.test", Identities: []WorkloadIdentity{identity}}}
	authenticator, err := NewRefreshingMTLSWorkloadAuthenticator(t.Context(), source,
		WorkloadIdentityLifecycleConfig{ReloadInterval: time.Second, MaxStaleness: 5 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	source.Set(WorkloadIdentitySnapshot{TrustDomain: "other.test", Identities: []WorkloadIdentity{identity}}, nil)
	if err := authenticator.Refresh(t.Context()); err == nil {
		t.Fatal("trust-domain replacement accepted")
	}
	if _, err := authenticator.AuthenticateWorkload(t.Context(), workloadTLSState(certificate)); err != nil {
		t.Fatalf("valid previous snapshot was not preserved: %v", err)
	}
	source.Set(WorkloadIdentitySnapshot{}, errors.New("registry unavailable"))
	clock.Advance(2 * time.Second)
	if _, err := authenticator.AuthenticateWorkload(t.Context(), workloadTLSState(certificate)); err != nil {
		t.Fatalf("bounded last-known-good snapshot rejected early: %v", err)
	}
	clock.Advance(5 * time.Second)
	if _, err := authenticator.AuthenticateWorkload(t.Context(), workloadTLSState(certificate)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("stale identity authority did not fail closed: %v", err)
	}
}

func TestWorkloadIdentityLifecycleRejectsInvalidConfiguration(t *testing.T) {
	source := &mutableWorkloadIdentitySource{snapshot: WorkloadIdentitySnapshot{TrustDomain: "pqcscan.test"}}
	for name, config := range map[string]WorkloadIdentityLifecycleConfig{
		"short reload": {ReloadInterval: time.Millisecond, MaxStaleness: time.Second},
		"long reload":  {ReloadInterval: 2 * time.Hour, MaxStaleness: time.Second},
		"short stale":  {ReloadInterval: time.Second, MaxStaleness: time.Millisecond},
		"long stale":   {ReloadInterval: time.Second, MaxStaleness: 25 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewRefreshingMTLSWorkloadAuthenticator(t.Context(), source, config); err == nil {
				t.Fatal("unsafe lifecycle bounds accepted")
			}
		})
	}
}
