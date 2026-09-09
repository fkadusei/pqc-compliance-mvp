package directory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"reflect"
	"testing"
	"time"

	ldap "github.com/example/pqcscan/internal/thirdparty/go-ldap-v3"
)

func TestLDAPTransportConstructionIsProviderAndDependencyBound(t *testing.T) {
	config := ldapConfiguration()
	trust := fixedTrustSource{}
	credentials := callbackCredentialSource{calls: 1}
	transport, err := NewLDAPTransport(config, trust, credentials)
	if err != nil || transport.Descriptor() != config {
		t.Fatalf("transport=%+v error=%v", transport, err)
	}
	for name, function := range map[string]func() error{
		"active directory": func() error { _, err := NewLDAPTransport(adConfiguration(), trust, credentials); return err },
		"missing trust":    func() error { _, err := NewLDAPTransport(config, nil, credentials); return err },
		"missing custody":  func() error { _, err := NewLDAPTransport(config, trust, nil); return err },
		"missing dialer": func() error {
			_, err := newLDAPTransport(config, trust, credentials, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := function(); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("error=%v want invalid contract", err)
			}
		})
	}
}

func TestInternalLDAPWireForkExposesOnlySimpleBind(t *testing.T) {
	requestType := reflect.TypeOf(ldap.SimpleBindRequest{})
	if _, exists := requestType.FieldByName("AllowEmptyPassword"); exists {
		t.Fatal("internal LDAP bind request exposes empty-password authority")
	}
	connectionType := reflect.TypeOf(&ldap.Conn{})
	for _, method := range []string{
		"UnauthenticatedBind", "ExternalBind", "MD5Bind", "DigestMD5Bind",
		"NTLMBind", "NTLMUnauthenticatedBind", "NTLMBindWithHash", "NTLMChallengeBind",
		"GSSAPIBind", "GSSAPIBindRequest", "GSSAPIBindRequestWithAPOptions",
	} {
		if _, exists := connectionType.MethodByName(method); exists {
			t.Fatalf("internal LDAP wire fork exposes forbidden bind method %q", method)
		}
	}
}

func TestTrustBundleAcceptsOnlyBoundedUniqueCAAnchors(t *testing.T) {
	ca := testCertificatePEM(t, true)
	if _, err := parseTrustBundle(ca); err != nil {
		t.Fatalf("valid CA rejected: %v", err)
	}
	leaf := testCertificatePEM(t, false)
	for name, value := range map[string][]byte{
		"empty":       nil,
		"leaf":        leaf,
		"duplicate":   append(append([]byte(nil), ca...), ca...),
		"private key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-a-key")}),
		"trailing":    append(append([]byte(nil), ca...), []byte("unexpected")...),
		"oversized":   make([]byte, maximumTrustBundleBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseTrustBundle(value); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("error=%v want invalid contract", err)
			}
		})
	}
	clear(ca)
	clear(leaf)
}

func TestServiceCredentialCallbackMustBeSynchronousAndExactlyOnce(t *testing.T) {
	for _, test := range []struct {
		name      string
		calls     int
		wantBinds int
		wantError bool
	}{
		{name: "once", calls: 1, wantBinds: 1},
		{name: "missing", calls: 0, wantError: true},
		{name: "repeated", calls: 2, wantBinds: 1, wantError: true},
		{name: "ignored callback error", calls: 1, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientSide, serverSide := net.Pipe()
			defer clientSide.Close()
			defer serverSide.Close()
			client := &fakeLDAPClient{}
			credentials := callbackCredentialSource{calls: test.calls}
			if test.name == "ignored callback error" {
				credentials.bindDN = "not-a-valid-dn"
			}
			connection := &ldapConnection{config: ldapConfiguration(), credentials: credentials, client: client, network: clientSide}
			_, err := connection.ServiceBind(context.Background(), connection.config.ServiceCredentialReference)
			if (err != nil) != test.wantError {
				t.Fatalf("error=%v wantError=%v", err, test.wantError)
			}
			if client.binds != test.wantBinds {
				t.Fatalf("binds=%d want=%d", client.binds, test.wantBinds)
			}
		})
	}

	t.Run("callback retained past source return", func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		defer serverSide.Close()
		client := &fakeLDAPClient{}
		source := &retainingCredentialSource{}
		connection := &ldapConnection{config: ldapConfiguration(), credentials: source, client: client, network: clientSide}
		if _, err := connection.ServiceBind(context.Background(), connection.config.ServiceCredentialReference); err == nil {
			t.Fatal("credential source without an in-scope callback succeeded")
		}
		if source.callback == nil {
			t.Fatal("test source did not retain callback")
		}
		if err := source.callback("uid=service,dc=example,dc=test", []byte("temporary-test-password")); err == nil {
			t.Fatal("late callback succeeded")
		}
		if client.binds != 0 {
			t.Fatalf("late callback performed %d binds", client.binds)
		}
	})
}

func TestLDAPTransportDialHonorsCancellation(t *testing.T) {
	config := ldapConfiguration()
	ca := testCertificatePEM(t, true)
	defer clear(ca)
	transport, err := newLDAPTransport(config, memoryTrustSource{bundle: TrustBundle{
		Reference: config.TrustReference, CertificatesPEM: ca}}, callbackCredentialSource{calls: 1}, blockingDialer{})
	if err != nil {
		t.Fatalf("new transport: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = transport.Connect(ctx, ConnectionRequest{Endpoint: config.Endpoint, Transport: config.Transport,
		TLSProfile: config.TLSProfile, ServerName: config.ServerName, TrustReference: config.TrustReference})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error=%v want unavailable", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("cancelled dial took %v", elapsed)
	}
}

func TestLDAPTransportReconstructsSearchFilterBeforeNetwork(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()
	client := &fakeLDAPClient{}
	config := ldapConfiguration()
	connection := &ldapConnection{config: config, credentials: callbackCredentialSource{calls: 1}, client: client, network: clientSide}
	_, err := connection.SearchUser(context.Background(), SearchRequest{BaseDN: config.BaseDN, Login: "alice",
		Filter: "(objectClass=*)", StableIDAttribute: config.StableIDAttribute,
		GroupStrategy: config.GroupStrategy, SizeLimit: 2, FollowReferrals: false})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error=%v want unavailable", err)
	}
	if client.searches != 0 {
		t.Fatalf("substituted filter performed %d searches", client.searches)
	}
}

type fixedTrustSource struct{}

func (fixedTrustSource) ResolveDirectoryTrust(context.Context, string) (TrustBundle, error) {
	return TrustBundle{}, nil
}

type memoryTrustSource struct{ bundle TrustBundle }

func (source memoryTrustSource) ResolveDirectoryTrust(context.Context, string) (TrustBundle, error) {
	return source.bundle, nil
}

type blockingDialer struct{}

func (blockingDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type callbackCredentialSource struct {
	calls  int
	bindDN string
}

func (source callbackCredentialSource) UseDirectoryServiceCredential(_ context.Context, _ string, function func(string, []byte) error) error {
	bindDN := source.bindDN
	if bindDN == "" {
		bindDN = "uid=service,dc=example,dc=test"
	}
	invoke := func() {
		for index := 0; index < source.calls; index++ {
			_ = function(bindDN, []byte("temporary-test-password"))
		}
	}
	invoke()
	return nil
}

type retainingCredentialSource struct {
	callback func(string, []byte) error
}

func (source *retainingCredentialSource) UseDirectoryServiceCredential(_ context.Context, _ string, function func(string, []byte) error) error {
	source.callback = function
	return nil
}

type fakeLDAPClient struct {
	binds    int
	searches int
}

func (client *fakeLDAPClient) Bind(string, string) error {
	client.binds++
	return nil
}
func (client *fakeLDAPClient) Search(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	client.searches++
	return &ldap.SearchResult{}, nil
}
func (*fakeLDAPClient) TLSConnectionState() (tls.ConnectionState, bool) {
	return tls.ConnectionState{}, false
}
func (*fakeLDAPClient) SetTimeout(time.Duration) {}
func (*fakeLDAPClient) Close() error             { return nil }

func testCertificatePEM(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PQCScan test certificate"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		IsCA: isCA, KeyUsage: x509.KeyUsageDigitalSignature}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
