package transporttls

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type mutableRevocationSource struct {
	mu   sync.Mutex
	list *x509.RevocationList
	err  error
}

func (s *mutableRevocationSource) LoadRevocationList(context.Context) (*x509.RevocationList, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return cloneRevocationList(s.list), nil
}

func (s *mutableRevocationSource) Set(list *x509.RevocationList, err error) {
	s.mu.Lock()
	s.list, s.err = list, err
	s.mu.Unlock()
}

func createRevocationList(t *testing.T, authority lifecycleAuthority, now time.Time, number int64, revoked ...int64) *x509.RevocationList {
	t.Helper()
	entries := make([]x509.RevocationListEntry, len(revoked))
	for index, serial := range revoked {
		entries[index] = x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: now.Add(-time.Second)}
	}
	template := &x509.RevocationList{SignatureAlgorithm: authority.certificate.SignatureAlgorithm,
		RevokedCertificateEntries: entries, Number: big.NewInt(number), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour)}
	der, err := x509.CreateRevocationList(rand.Reader, template, authority.certificate, authority.privateKey)
	if err != nil {
		t.Fatal(err)
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestRevocationLifecycleRejectsRevokedClientAndWrongIssuer(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := &lifecycleClock{now: now}
	authority := newLifecycleAuthority(t, now, 1)
	otherAuthority := newLifecycleAuthority(t, now, 2)
	clientIdentity := "spiffe://pqcscan.test/organizations/org-001/collectors/collector-001"
	clientCertificate := authority.issue(t, now, 21, x509.ExtKeyUsageClientAuth, "", clientIdentity)
	serverCertificate := authority.issue(t, now, 22, x509.ExtKeyUsageServerAuth, "localhost", "")
	serverManager, err := NewServerLifecycle(t.Context(), &mutableConfigSource{config: lifecycleServerConfig(authority, serverCertificate)},
		LifecycleConfig{ReloadInterval: time.Second, RefreshBefore: time.Minute, MaxStaleness: 5 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	revocationSource := &mutableRevocationSource{list: createRevocationList(t, authority, now, 1)}
	revocations, err := NewRevocationLifecycle(t.Context(), revocationSource,
		RevocationLifecycleConfig{ReloadInterval: time.Second, MaxStaleness: 5 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := serverManager.ServerTLSConfigWithRevocation(revocations)
	if err != nil {
		t.Fatal(err)
	}
	server := newLocalUnstartedTLSServer(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), serverTLS)
	defer server.Close()

	clientConfig := lifecycleClientConfig(authority, clientCertificate)
	client := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: clientConfig, ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
	request := func(wantSuccess bool) {
		t.Helper()
		response, requestErr := client.Get(server.URL)
		if wantSuccess {
			if requestErr != nil {
				t.Fatal(requestErr)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("status=%d", response.StatusCode)
			}
			return
		}
		if requestErr == nil {
			response.Body.Close()
			t.Fatal("revoked or unverifiable client certificate accepted")
		}
	}
	request(true)

	revocationSource.Set(createRevocationList(t, otherAuthority, now, 2), nil)
	clock.Advance(2 * time.Second)
	client.Transport.(*http.Transport).CloseIdleConnections()
	request(false)

	revocationSource.Set(createRevocationList(t, authority, clock.Time(), 3, 21), nil)
	clock.Advance(2 * time.Second)
	client.Transport.(*http.Transport).CloseIdleConnections()
	request(false)
}

func TestRevocationLifecycleAllowsNoCertificateAndFailsClosedAfterStaleness(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clock := &lifecycleClock{now: now}
	authority := newLifecycleAuthority(t, now, 1)
	serverCertificate := authority.issue(t, now, 22, x509.ExtKeyUsageServerAuth, "localhost", "")
	serverManager, err := NewServerLifecycle(t.Context(), &mutableConfigSource{config: lifecycleServerConfig(authority, serverCertificate)},
		LifecycleConfig{ReloadInterval: time.Second, RefreshBefore: time.Minute, MaxStaleness: 10 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	source := &mutableRevocationSource{list: createRevocationList(t, authority, now, 1)}
	revocations, err := NewRevocationLifecycle(t.Context(), source,
		RevocationLifecycleConfig{ReloadInterval: time.Second, MaxStaleness: 3 * time.Second, Now: clock.Time})
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := serverManager.ServerTLSConfigWithRevocation(revocations)
	if err != nil {
		t.Fatal(err)
	}
	server := newLocalUnstartedTLSServer(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}), serverTLS)
	defer server.Close()

	unauthenticatedTLS := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: authority.pool, ServerName: "localhost"} // #nosec G402 -- exact test trust.
	unauthenticated := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: unauthenticatedTLS, ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
	response, err := unauthenticated.Get(server.URL)
	if err != nil {
		t.Fatalf("certificate-free health traffic rejected: %v", err)
	}
	response.Body.Close()

	identity := "spiffe://pqcscan.test/organizations/org-001/collectors/collector-001"
	clientTLS := lifecycleClientConfig(authority, authority.issue(t, now, 21, x509.ExtKeyUsageClientAuth, "", identity))
	client := &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: clientTLS, ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
	source.Set(nil, errors.New("revocation provider unavailable"))
	clock.Advance(2 * time.Second)
	client.Transport.(*http.Transport).CloseIdleConnections()
	if response, err = client.Get(server.URL); err != nil {
		t.Fatalf("bounded last-known-good CRL rejected early: %v", err)
	}
	response.Body.Close()
	clock.Advance(3 * time.Second)
	client.Transport.(*http.Transport).CloseIdleConnections()
	if response, err = client.Get(server.URL); err == nil {
		response.Body.Close()
		t.Fatal("client accepted after revocation data exceeded staleness bound")
	}
}

func TestRevocationLifecycleRejectsInvalidValidityAndUnsafeArguments(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority := newLifecycleAuthority(t, now, 1)
	valid := createRevocationList(t, authority, now, 1)
	for name, mutate := range map[string]func(*x509.RevocationList){
		"future":  func(list *x509.RevocationList) { list.ThisUpdate = now.Add(time.Minute) },
		"expired": func(list *x509.RevocationList) { list.NextUpdate = now },
		"unknown": func(list *x509.RevocationList) { list.SignatureAlgorithm = x509.UnknownSignatureAlgorithm },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := cloneRevocationList(valid)
			mutate(candidate)
			if _, err := NewRevocationLifecycle(t.Context(), &mutableRevocationSource{list: candidate},
				RevocationLifecycleConfig{Now: func() time.Time { return now }}); err == nil {
				t.Fatal("invalid revocation list accepted")
			}
		})
	}
	if _, err := NewRevocationLifecycle(t.Context(), nil, RevocationLifecycleConfig{}); err == nil {
		t.Fatal("nil revocation provider accepted")
	}
	if _, err := (&ConfigManager{}).ServerTLSConfigWithRevocation(&RevocationManager{}); err == nil {
		t.Fatal("non-server manager accepted")
	}
}

func TestRevocationLifecycleRejectsRollbackAndSameNumberSubstitution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority := newLifecycleAuthority(t, now, 1)
	source := &mutableRevocationSource{list: createRevocationList(t, authority, now, 2)}
	manager, err := NewRevocationLifecycle(t.Context(), source, RevocationLifecycleConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for name, candidate := range map[string]*x509.RevocationList{
		"lower number":                createRevocationList(t, authority, now, 1),
		"same number changed content": createRevocationList(t, authority, now, 2, 21),
	} {
		t.Run(name, func(t *testing.T) {
			source.Set(candidate, nil)
			if err := manager.Refresh(t.Context()); err == nil {
				t.Fatal("CRL rollback or same-number substitution accepted")
			}
		})
	}
}

func TestFileRevocationSourceIsStrictBoundedAndSnapshotIsImmutable(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority := newLifecycleAuthority(t, now, 1)
	list := createRevocationList(t, authority, now, 1, 21)
	path := filepath.Join(t.TempDir(), "client.crl.pem")
	body := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: list.Raw})
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}
	manager, err := NewRevocationLifecycle(t.Context(), FileRevocationSource{Path: path},
		RevocationLifecycleConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	first, err := manager.Current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first.Raw[0] ^= 0xff
	first.RevokedCertificateEntries[0].SerialNumber.SetInt64(999)
	second, err := manager.Current(t.Context())
	if err != nil || second.RevokedCertificateEntries[0].SerialNumber.Int64() != 21 || second.Raw[0] == first.Raw[0] {
		t.Fatalf("mutable CRL snapshot escaped: list=%+v error=%v", second, err)
	}
	if err := os.WriteFile(path, append(body, body...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileRevocationSource{Path: path}).LoadRevocationList(t.Context()); err == nil {
		t.Fatal("multiple PEM blocks accepted")
	}
}

func TestFileRevocationSourceLoadsContainedKubernetesAtomicReplacement(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	authority := newLifecycleAuthority(t, now, 1)
	mount := t.TempDir()
	name := "client-ca.crl.pem"
	for version, number := range map[string]int64{"..2026_08_25_1": 1, "..2026_08_25_2": 2} {
		directory := filepath.Join(mount, version)
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		list := createRevocationList(t, authority, now, number)
		body := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: list.Raw})
		if err := os.WriteFile(filepath.Join(directory, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("..2026_08_25_1", filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(mount, name)
	if err := os.Symlink(filepath.Join("..data", name), path); err != nil {
		t.Fatal(err)
	}
	first, err := (FileRevocationSource{Path: path}).LoadRevocationList(t.Context())
	if err != nil || first.Number.Int64() != 1 {
		t.Fatalf("initial CRL=%+v error=%v", first, err)
	}
	next := filepath.Join(mount, "..data-next")
	if err := os.Symlink("..2026_08_25_2", next); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, filepath.Join(mount, "..data")); err != nil {
		t.Fatal(err)
	}
	second, err := (FileRevocationSource{Path: path}).LoadRevocationList(t.Context())
	if err != nil || second.Number.Int64() != 2 {
		t.Fatalf("rotated CRL=%+v error=%v", second, err)
	}
}

var _ RevocationSource = (*mutableRevocationSource)(nil)
