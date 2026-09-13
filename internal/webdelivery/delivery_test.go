package webdelivery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

type admissionFixture struct{ calls atomic.Int32 }

func (*admissionFixture) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "production-listener-admission", Class: webaccess.ClassProduction}
}
func (fixture *admissionFixture) AdmitProviderIngress(context.Context, webaccess.OpaqueValue,
	providermanagement.IngressOperation, time.Time) (providermanagement.IngressDecision, error) {
	fixture.calls.Add(1)
	return providermanagement.IngressDecision{Allowed: true}, nil
}

func TestSeparatedTLSListenersCloseCrossPlaneRoutesCookiesAndHeaders(t *testing.T) {
	publicListener := listenLocal(t)
	privateListener := listenLocal(t)
	publicConfig := listenerConfig("public-user", publicListener.Addr().String(), identityprofile.DeploymentProductionUser)
	privateConfig := listenerConfig("private-admin", privateListener.Addr().String(), identityprofile.DeploymentProductionAdmin)
	publicTLS, publicRoots := listenerTLS(t, 1001)
	privateTLS, privateRoots := listenerTLS(t, 1002)
	admission := &admissionFixture{}
	providerCalls := atomic.Int32{}
	providerBoundary, err := webbff.NewProductionProviderBoundary(webbff.ProductionProviderBoundaryConfig{
		PrivateOrigin: privateConfig.Origin, OrganizationID: privateConfig.OrganizationID, RequestTimeout: 5 * time.Second},
		admission, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			providerCalls.Add(1)
			writer.WriteHeader(http.StatusNoContent)
		}), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	publicCalls, privateCalls := atomic.Int32{}, atomic.Int32{}
	pair, err := NewPair(publicConfig, privateConfig, Handlers{
		PublicUser: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			publicCalls.Add(1)
			writer.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(writer, "public:"+request.URL.Path)
		}),
		PrivateAdmin: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			privateCalls.Add(1)
			writer.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(writer, "private:"+request.URL.Path)
		}), PrivateProviders: providerBoundary}, publicTLS, privateTLS)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- pair.Serve(ctx, publicListener, privateListener) }()
	publicClient := listenerClient(publicRoots)
	privateClient := listenerClient(privateRoots)
	waitForListener(t, publicClient, publicConfig.Origin+"/livez")
	waitForListener(t, privateClient, privateConfig.Origin+"/livez")

	assertResponse(t, publicClient, request(t, http.MethodGet, publicConfig.Origin+"/", "", ""), http.StatusOK, "public:/")
	assertResponse(t, publicClient, request(t, http.MethodGet, publicConfig.Origin+"/admin/api/status", "", ""), http.StatusNotFound, "")
	assertResponse(t, privateClient, request(t, http.MethodGet, privateConfig.Origin+"/admin/status", "", ""), http.StatusOK, "private:/admin/status")
	assertResponse(t, privateClient, request(t, http.MethodGet, privateConfig.Origin+"/v1/assets", "", ""), http.StatusNotFound, "")

	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	providerRequest := request(t, http.MethodGet, privateConfig.Origin+"/admin/api/identity-providers", "__Host-pqcscan-session", session.Reveal())
	assertResponse(t, privateClient, providerRequest, http.StatusNoContent, "")
	if admission.calls.Load() != 1 || providerCalls.Load() != 1 {
		t.Fatalf("provider admission=%d downstream=%d", admission.calls.Load(), providerCalls.Load())
	}
	assertResponse(t, publicClient, request(t, http.MethodGet, publicConfig.Origin+"/", "__Host-pqcscan-session", session.Reveal()), http.StatusBadRequest, "")
	assertResponse(t, privateClient, request(t, http.MethodGet, privateConfig.Origin+"/admin/status", "__Host-pqcscan-user-session", session.Reveal()), http.StatusBadRequest, "")
	forwarded := request(t, http.MethodGet, publicConfig.Origin+"/", "", "")
	forwarded.Header.Set("X-Forwarded-For", "192.0.2.1")
	assertResponse(t, publicClient, forwarded, http.StatusBadRequest, "")
	wrongHost := request(t, http.MethodGet, publicConfig.Origin+"/", "", "")
	wrongHost.Host = "attacker.example.test"
	assertResponse(t, publicClient, wrongHost, http.StatusBadRequest, "")

	tls12 := listenerClient(publicRoots)
	tls12.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
	if response, err := tls12.Get(publicConfig.Origin + "/"); err == nil {
		response.Body.Close()
		t.Fatal("TLS 1.2 reached public listener")
	}
	if publicCalls.Load() != 2 || privateCalls.Load() != 2 {
		t.Fatalf("public calls=%d private calls=%d", publicCalls.Load(), privateCalls.Load())
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("separated listeners did not shut down")
	}
}

func TestPairRejectsMixedProfilesOriginsAddressesCertificatesAndProviderAuthority(t *testing.T) {
	publicListener := listenLocal(t)
	privateListener := listenLocal(t)
	defer publicListener.Close()
	defer privateListener.Close()
	publicConfig := listenerConfig("public-user", publicListener.Addr().String(), identityprofile.DeploymentProductionUser)
	privateConfig := listenerConfig("private-admin", privateListener.Addr().String(), identityprofile.DeploymentProductionAdmin)
	publicTLS, _ := listenerTLS(t, 2001)
	privateTLS, _ := listenerTLS(t, 2002)
	admission := &admissionFixture{}
	provider, _ := webbff.NewProductionProviderBoundary(webbff.ProductionProviderBoundaryConfig{PrivateOrigin: privateConfig.Origin,
		OrganizationID: privateConfig.OrganizationID, RequestTimeout: 5 * time.Second}, admission, http.NotFoundHandler(), time.Now)
	handlers := Handlers{PublicUser: http.NotFoundHandler(), PrivateAdmin: http.NotFoundHandler(), PrivateProviders: provider}
	if _, err := NewPair(publicConfig, privateConfig, handlers, publicTLS, privateTLS); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		alter func(*ListenerConfig, *ListenerConfig, *Handlers, **tls.Config, **tls.Config)
	}{
		{"same address", func(public, private *ListenerConfig, _ *Handlers, _, _ **tls.Config) {
			private.ListenAddress = public.ListenAddress
		}},
		{"same origin", func(public, private *ListenerConfig, _ *Handlers, _, _ **tls.Config) { private.Origin = public.Origin }},
		{"public admin profile", func(public, _ *ListenerConfig, _ *Handlers, _, _ **tls.Config) {
			public.Profile.Deployment = identityprofile.DeploymentProductionAdmin
		}},
		{"private user profile", func(_, private *ListenerConfig, _ *Handlers, _, _ **tls.Config) {
			private.Profile.Deployment = identityprofile.DeploymentProductionUser
		}},
		{"same certificate", func(_ *ListenerConfig, _ *ListenerConfig, _ *Handlers, public, private **tls.Config) {
			*private = *public
		}},
		{"TLS downgrade", func(_ *ListenerConfig, _ *ListenerConfig, _ *Handlers, public, _ **tls.Config) {
			copy := (*public).Clone()
			copy.MinVersion = tls.VersionTLS12
			*public = copy
		}},
		{"unbounded read", func(public, _ *ListenerConfig, _ *Handlers, _, _ **tls.Config) {
			public.ReadTimeout = 0
		}},
		{"missing provider boundary", func(_ *ListenerConfig, _ *ListenerConfig, handlers *Handlers, _, _ **tls.Config) {
			handlers.PrivateProviders = nil
		}},
		{"provider origin mismatch", func(_ *ListenerConfig, private *ListenerConfig, _ *Handlers, _, _ **tls.Config) {
			private.Origin = "https://admin.example.test"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			public, private, selectedHandlers := publicConfig, privateConfig, handlers
			selectedPublicTLS, selectedPrivateTLS := publicTLS, privateTLS
			test.alter(&public, &private, &selectedHandlers, &selectedPublicTLS, &selectedPrivateTLS)
			if _, err := NewPair(public, private, selectedHandlers, selectedPublicTLS, selectedPrivateTLS); err == nil {
				t.Fatal("unsafe listener pair accepted")
			}
		})
	}
}

func TestPrivateListenerFailureStopsPublicListener(t *testing.T) {
	publicListener := listenLocal(t)
	privateListener := listenLocal(t)
	publicConfig := listenerConfig("public-user", publicListener.Addr().String(), identityprofile.DeploymentProductionUser)
	privateConfig := listenerConfig("private-admin", privateListener.Addr().String(), identityprofile.DeploymentProductionAdmin)
	publicTLS, _ := listenerTLS(t, 3001)
	privateTLS, _ := listenerTLS(t, 3002)
	admission := &admissionFixture{}
	provider, _ := webbff.NewProductionProviderBoundary(webbff.ProductionProviderBoundaryConfig{PrivateOrigin: privateConfig.Origin,
		OrganizationID: privateConfig.OrganizationID, RequestTimeout: 5 * time.Second}, admission, http.NotFoundHandler(), time.Now)
	pair, _ := NewPair(publicConfig, privateConfig, Handlers{PublicUser: http.NotFoundHandler(),
		PrivateAdmin: http.NotFoundHandler(), PrivateProviders: provider}, publicTLS, privateTLS)
	privateListener.Close()
	err := pair.Serve(t.Context(), publicListener, privateListener)
	if err == nil || !strings.Contains(err.Error(), "private listener stopped") {
		t.Fatalf("listener failure error=%v", err)
	}
	client := listenerClient(x509.NewCertPool())
	client.Timeout = 250 * time.Millisecond
	if response, requestErr := client.Get(publicConfig.Origin + "/"); requestErr == nil {
		response.Body.Close()
		t.Fatal("public listener remained available after private listener failure")
	}
}

func listenerConfig(id, address string, deployment identityprofile.DeploymentProfile) ListenerConfig {
	profile := identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion, Deployment: deployment,
		PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive}
	return ListenerConfig{SchemaVersion: SchemaVersion, ListenerID: id, OrganizationID: "org-listener",
		ListenAddress: address, Origin: "https://" + address, Profile: profile,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
		ShutdownTimeout: 2 * time.Second, MaximumHeaderBytes: 16 << 10}
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return listener
}

func listenerTLS(t *testing.T, serial int64) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: certificate}},
		ClientAuth: tls.NoClientCert, NextProtos: []string{"h2", "http/1.1"}}, roots
}

func listenerClient(roots *x509.CertPool) *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{ // #nosec G402 -- exact test roots and TLS 1.3.
		MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"http/1.1"}}}, Timeout: 2 * time.Second}
}

func waitForListener(t *testing.T, client *http.Client, target string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(target)
		if err == nil {
			response.Body.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("listener did not become available")
}

func request(t *testing.T, method, target, cookieName, cookieValue string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cookieName != "" {
		request.AddCookie(&http.Cookie{Name: cookieName, Value: cookieValue})
	}
	return request
}

func assertResponse(t *testing.T, client *http.Client, request *http.Request, status int, body string) {
	t.Helper()
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	actual, _ := io.ReadAll(response.Body)
	if response.StatusCode != status || (body != "" && string(actual) != body) {
		t.Fatalf("status=%d body=%q want_status=%d want_body=%q", response.StatusCode, actual, status, body)
	}
}

var _ providermanagement.ProviderIngressAdmission = (*admissionFixture)(nil)
