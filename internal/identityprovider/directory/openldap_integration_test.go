//go:build openldap_integration

package directory

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
)

func TestOpenLDAPEncryptedAuthentication(t *testing.T) {
	ldapsPort := requiredTestEnvironment(t, "PQC_OPENLDAP_LDAPS_PORT")
	startTLSPort := requiredTestEnvironment(t, "PQC_OPENLDAP_STARTTLS_PORT")
	caPath := requiredTestEnvironment(t, "PQC_OPENLDAP_CA_FILE")
	servicePasswordPath := requiredTestEnvironment(t, "PQC_OPENLDAP_SERVICE_PASSWORD_FILE")
	userPasswordPath := requiredTestEnvironment(t, "PQC_OPENLDAP_USER_PASSWORD_FILE")

	trustReference := "trust:openldap-test-ca:v1"
	credentialReference := "custody:openldap-test-service:v1"
	trust := testFileTrustSource{reference: trustReference, path: caPath}
	credentials := testFileCredentialSource{reference: credentialReference,
		bindDN: "uid=pqcscan-service,ou=people,dc=pqcscan,dc=test", path: servicePasswordPath}

	var first Result
	tests := []struct {
		name      string
		transport TransportMode
		port      string
	}{
		{name: "ldaps", transport: TransportLDAPS, port: ldapsPort},
		{name: "starttls", transport: TransportStartTLS, port: startTLSPort},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := openLDAPTestConfiguration(test.transport, test.port, trustReference, credentialReference)
			dialer := exactLoopbackDialer{expected: "openldap.pqcscan.test:" + test.port,
				target: net.JoinHostPort(requiredTestEnvironment(t, "PQC_OPENLDAP_DIAL_HOST"), test.port)}
			transport, err := newLDAPTransport(config, trust, credentials, dialer)
			if err != nil {
				t.Fatalf("new transport: %v", err)
			}
			admission := &testAdmission{}
			provider, err := New(config, admission, transport)
			if err != nil {
				t.Fatalf("new provider: %v", err)
			}
			passwordValue := readTestSecret(t, userPasswordPath)
			password, err := NewPassword(passwordValue)
			clear(passwordValue)
			if err != nil {
				t.Fatalf("new password: %v", err)
			}
			defer password.Destroy()
			result, err := provider.Authenticate(context.Background(), Request{SchemaVersion: SchemaVersion,
				RequestID: "openldap-" + test.name, Login: "alice", Password: password,
				SourceDigest: strings.Repeat("a", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)})
			if err != nil {
				t.Fatalf("authenticate: %v", err)
			}
			if ValidateResult(result) != nil || result.StableID == "" || len(result.GroupStableIDs) != 1 || admission.calls != 1 {
				t.Fatalf("unexpected result: %+v admission=%d", result, admission.calls)
			}
			if index == 0 {
				first = result
			} else if result.StableID != first.StableID || strings.Join(result.GroupStableIDs, ",") != strings.Join(first.GroupStableIDs, ",") {
				t.Fatalf("transport modes projected different identity: first=%+v current=%+v", first, result)
			}
		})
	}
}

func TestOpenLDAPDeniesInvalidCredentialInjectionAndTrust(t *testing.T) {
	port := requiredTestEnvironment(t, "PQC_OPENLDAP_LDAPS_PORT")
	startTLSPort := requiredTestEnvironment(t, "PQC_OPENLDAP_STARTTLS_PORT")
	caPath := requiredTestEnvironment(t, "PQC_OPENLDAP_CA_FILE")
	wrongCAPath := requiredTestEnvironment(t, "PQC_OPENLDAP_WRONG_CA_FILE")
	servicePasswordPath := requiredTestEnvironment(t, "PQC_OPENLDAP_SERVICE_PASSWORD_FILE")
	userPasswordPath := requiredTestEnvironment(t, "PQC_OPENLDAP_USER_PASSWORD_FILE")
	trustReference := "trust:openldap-test-ca:v1"
	credentialReference := "custody:openldap-test-service:v1"
	config := openLDAPTestConfiguration(TransportLDAPS, port, trustReference, credentialReference)
	dialer := exactLoopbackDialer{expected: "openldap.pqcscan.test:" + port,
		target: net.JoinHostPort(requiredTestEnvironment(t, "PQC_OPENLDAP_DIAL_HOST"), port)}

	newProvider := func(t *testing.T, trust TrustSource, credentials ServiceCredentialSource) *Provider {
		t.Helper()
		transport, err := newLDAPTransport(config, trust, credentials, dialer)
		if err != nil {
			t.Fatalf("new transport: %v", err)
		}
		provider, err := New(config, &testAdmission{}, transport)
		if err != nil {
			t.Fatalf("new provider: %v", err)
		}
		return provider
	}
	goodTrust := testFileTrustSource{reference: trustReference, path: caPath}
	goodCredentials := testFileCredentialSource{reference: credentialReference,
		bindDN: "uid=pqcscan-service,ou=people,dc=pqcscan,dc=test", path: servicePasswordPath}

	for _, test := range []struct {
		name      string
		login     string
		password  []byte
		wantError error
	}{
		{name: "wrong password", login: "alice", password: []byte("definitely-not-the-password"), wantError: ErrUnauthenticated},
		{name: "filter injection", login: `alice*)(uid=*)`, password: readTestSecret(t, userPasswordPath), wantError: ErrUnauthenticated},
		{name: "missing user", login: "nobody", password: readTestSecret(t, userPasswordPath), wantError: ErrUnauthenticated},
		{name: "duplicate login", login: "duplicate", password: readTestSecret(t, userPasswordPath), wantError: ErrUnauthenticated},
		{name: "group limit", login: "bob", password: readTestSecret(t, userPasswordPath), wantError: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			password, err := NewPassword(test.password)
			clear(test.password)
			if err != nil {
				t.Fatalf("new password: %v", err)
			}
			defer password.Destroy()
			_, err = newProvider(t, goodTrust, goodCredentials).Authenticate(context.Background(), Request{
				SchemaVersion: SchemaVersion, RequestID: "deny-" + strings.ReplaceAll(test.name, " ", "-"), Login: test.login,
				Password: password, SourceDigest: strings.Repeat("b", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)})
			if !errors.Is(err, test.wantError) {
				t.Fatalf("error=%v want=%v", err, test.wantError)
			}
		})
	}

	t.Run("wrong trust", func(t *testing.T) {
		passwordValue := readTestSecret(t, userPasswordPath)
		password, err := NewPassword(passwordValue)
		clear(passwordValue)
		if err != nil {
			t.Fatalf("new password: %v", err)
		}
		defer password.Destroy()
		wrongTrust := testFileTrustSource{reference: trustReference, path: wrongCAPath}
		_, err = newProvider(t, wrongTrust, goodCredentials).Authenticate(context.Background(), Request{
			SchemaVersion: SchemaVersion, RequestID: "deny-wrong-trust", Login: "alice", Password: password,
			SourceDigest: strings.Repeat("c", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)})
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("error=%v want unavailable", err)
		}
	})

	t.Run("wrong service credential", func(t *testing.T) {
		passwordValue := readTestSecret(t, userPasswordPath)
		password, err := NewPassword(passwordValue)
		clear(passwordValue)
		if err != nil {
			t.Fatalf("new password: %v", err)
		}
		defer password.Destroy()
		badCredentials := testFileCredentialSource{reference: credentialReference,
			bindDN: "uid=pqcscan-service,ou=people,dc=pqcscan,dc=test", value: []byte("wrong-service-password")}
		_, err = newProvider(t, goodTrust, badCredentials).Authenticate(context.Background(), Request{
			SchemaVersion: SchemaVersion, RequestID: "deny-wrong-service", Login: "alice", Password: password,
			SourceDigest: strings.Repeat("d", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)})
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("error=%v want unavailable", err)
		}
	})

	t.Run("certificate name substitution", func(t *testing.T) {
		changed := config
		changed.ServerName = "substituted.pqcscan.test"
		changed.Endpoint = "ldaps://substituted.pqcscan.test:" + port
		transport, err := newLDAPTransport(changed, goodTrust, goodCredentials,
			exactLoopbackDialer{expected: "substituted.pqcscan.test:" + port,
				target: net.JoinHostPort(requiredTestEnvironment(t, "PQC_OPENLDAP_DIAL_HOST"), port)})
		if err != nil {
			t.Fatalf("new transport: %v", err)
		}
		provider, err := New(changed, &testAdmission{}, transport)
		if err != nil {
			t.Fatalf("new provider: %v", err)
		}
		passwordValue := readTestSecret(t, userPasswordPath)
		password, err := NewPassword(passwordValue)
		clear(passwordValue)
		if err != nil {
			t.Fatalf("new password: %v", err)
		}
		defer password.Destroy()
		_, err = provider.Authenticate(context.Background(), Request{SchemaVersion: SchemaVersion,
			RequestID: "deny-name-substitution", Login: "alice", Password: password,
			SourceDigest: strings.Repeat("f", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)})
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("error=%v want unavailable", err)
		}
	})

	t.Run("ldaps downgrade to plaintext listener", func(t *testing.T) {
		changed := openLDAPTestConfiguration(TransportLDAPS, startTLSPort, trustReference, credentialReference)
		transport, err := newLDAPTransport(changed, goodTrust, goodCredentials,
			exactLoopbackDialer{expected: "openldap.pqcscan.test:" + startTLSPort,
				target: net.JoinHostPort(requiredTestEnvironment(t, "PQC_OPENLDAP_DIAL_HOST"), startTLSPort)})
		if err != nil {
			t.Fatalf("new transport: %v", err)
		}
		provider, err := New(changed, &testAdmission{}, transport)
		if err != nil {
			t.Fatalf("new provider: %v", err)
		}
		passwordValue := readTestSecret(t, userPasswordPath)
		password, err := NewPassword(passwordValue)
		clear(passwordValue)
		if err != nil {
			t.Fatalf("new password: %v", err)
		}
		defer password.Destroy()
		_, err = provider.Authenticate(context.Background(), Request{SchemaVersion: SchemaVersion,
			RequestID: "deny-plaintext-listener", Login: "alice", Password: password,
			SourceDigest: strings.Repeat("1", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)})
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("error=%v want unavailable", err)
		}
	})
}

func TestOpenLDAPOutageFailsClosed(t *testing.T) {
	port := requiredTestEnvironment(t, "PQC_OPENLDAP_LDAPS_PORT")
	caPath := requiredTestEnvironment(t, "PQC_OPENLDAP_CA_FILE")
	servicePasswordPath := requiredTestEnvironment(t, "PQC_OPENLDAP_SERVICE_PASSWORD_FILE")
	userPasswordPath := requiredTestEnvironment(t, "PQC_OPENLDAP_USER_PASSWORD_FILE")
	trustReference := "trust:openldap-test-ca:v1"
	credentialReference := "custody:openldap-test-service:v1"
	config := openLDAPTestConfiguration(TransportLDAPS, port, trustReference, credentialReference)
	transport, err := newLDAPTransport(config, testFileTrustSource{reference: trustReference, path: caPath},
		testFileCredentialSource{reference: credentialReference, bindDN: "uid=pqcscan-service,ou=people,dc=pqcscan,dc=test", path: servicePasswordPath},
		exactLoopbackDialer{expected: "openldap.pqcscan.test:" + port,
			target: net.JoinHostPort(requiredTestEnvironment(t, "PQC_OPENLDAP_DIAL_HOST"), port)})
	if err != nil {
		t.Fatalf("new transport: %v", err)
	}
	provider, err := New(config, &testAdmission{}, transport)
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	passwordValue := readTestSecret(t, userPasswordPath)
	password, err := NewPassword(passwordValue)
	clear(passwordValue)
	if err != nil {
		t.Fatalf("new password: %v", err)
	}
	defer password.Destroy()
	_, err = provider.Authenticate(context.Background(), Request{SchemaVersion: SchemaVersion, RequestID: "deny-outage",
		Login: "alice", Password: password, SourceDigest: strings.Repeat("e", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("error=%v want unavailable", err)
	}
}

func openLDAPTestConfiguration(mode TransportMode, port, trustReference, credentialReference string) Configuration {
	scheme := "ldaps"
	if mode == TransportStartTLS {
		scheme = "ldap"
	}
	return Configuration{SchemaVersion: SchemaVersion, OrganizationID: "org-openldap-test", ProviderID: "provider-openldap-test",
		ConfigurationVersion: 1, Profile: identityprofile.IdentityLDAP, Plane: identityprofile.PlaneUser, Kind: KindLDAP,
		Endpoint: scheme + "://openldap.pqcscan.test:" + port, Transport: mode, TLSProfile: TLSProfileVersion,
		ServerName: "openldap.pqcscan.test", TrustReference: trustReference,
		ServiceCredentialReference: credentialReference, BaseDN: "dc=pqcscan,dc=test", LoginAttribute: "uid",
		UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID", StableIDKind: StableEntryUUID,
		GroupStrategy: GroupsLDAPEntryUUID, MaximumGroups: 8, OperationTimeoutSeconds: 5}
}

type exactLoopbackDialer struct {
	expected string
	target   string
}

func (dialer exactLoopbackDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != dialer.expected {
		return nil, errors.New("test dial authority mismatch")
	}
	return (&net.Dialer{}).DialContext(ctx, network, dialer.target)
}

type testFileTrustSource struct {
	reference string
	path      string
}

func (source testFileTrustSource) ResolveDirectoryTrust(_ context.Context, reference string) (TrustBundle, error) {
	if reference != source.reference {
		return TrustBundle{}, errors.New("test trust reference mismatch")
	}
	value, err := os.ReadFile(source.path)
	if err != nil {
		return TrustBundle{}, err
	}
	return TrustBundle{Reference: source.reference, CertificatesPEM: value}, nil
}

type testFileCredentialSource struct {
	reference string
	bindDN    string
	path      string
	value     []byte
}

func (source testFileCredentialSource) UseDirectoryServiceCredential(_ context.Context, reference string, function func(string, []byte) error) error {
	if reference != source.reference || function == nil {
		return errors.New("test credential reference mismatch")
	}
	value := append([]byte(nil), source.value...)
	if source.path != "" {
		var err error
		value, err = os.ReadFile(source.path)
		if err != nil {
			return err
		}
		value = trimOneLineEnding(value)
	}
	defer clear(value)
	return function(source.bindDN, value)
}

type testAdmission struct{ calls int }

func (admission *testAdmission) AdmitDirectoryAuthentication(context.Context, Attempt) error {
	admission.calls++
	return nil
}

func requiredTestEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required", name)
	}
	return value
}

func readTestSecret(t *testing.T, path string) []byte {
	t.Helper()
	value, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read protected test input: %v", err)
	}
	value = trimOneLineEnding(value)
	if len(value) == 0 || len(value) > MaximumPassword {
		clear(value)
		t.Fatal("protected test input is invalid")
	}
	return value
}

func trimOneLineEnding(value []byte) []byte {
	if len(value) > 0 && value[len(value)-1] == '\n' {
		value = value[:len(value)-1]
	}
	if len(value) > 0 && value[len(value)-1] == '\r' {
		value = value[:len(value)-1]
	}
	return value
}
