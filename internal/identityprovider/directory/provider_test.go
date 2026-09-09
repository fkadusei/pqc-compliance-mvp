package directory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
)

func TestDirectoryAuthenticationSourceDigestIsPurposeSeparatedAndCanonical(t *testing.T) {
	digest, err := DigestAuthenticationSource(netip.MustParseAddr("192.0.2.10"))
	if err != nil || len(digest) != 96 || digest != strings.ToLower(digest) {
		t.Fatalf("digest=%q error=%v", digest, err)
	}
	v6, err := DigestAuthenticationSource(netip.MustParseAddr("::ffff:192.0.2.10"))
	if err != nil || v6 != digest {
		t.Fatal("mapped address did not canonicalize")
	}
	if _, err := DigestAuthenticationSource(netip.Addr{}); err == nil {
		t.Fatal("invalid source accepted")
	}
}

type fakeAdmission struct {
	mu       sync.Mutex
	attempts []Attempt
	err      error
}

func (admission *fakeAdmission) AdmitDirectoryAuthentication(_ context.Context, attempt Attempt) error {
	admission.mu.Lock()
	defer admission.mu.Unlock()
	admission.attempts = append(admission.attempts, attempt)
	return admission.err
}

type fakeTransport struct {
	config   Configuration
	connects []ConnectionRequest
	connect  *fakeConnection
	err      error
}

func (transport *fakeTransport) Descriptor() Configuration { return transport.config }
func (transport *fakeTransport) Connect(_ context.Context, request ConnectionRequest) (Connection, error) {
	transport.connects = append(transport.connects, request)
	return transport.connect, transport.err
}

type fakeConnection struct {
	states          []SecurityState
	stateIndex      int
	calls           []string
	search          SearchRequest
	entries         []Entry
	serviceErr      error
	serviceEvidence BindEvidence
	searchErr       error
	userErr         error
	userEvidence    BindEvidence
	closeErr        error
	wantPassword    []byte
	passwordCopy    []byte
	credentialRef   string
}

func (connection *fakeConnection) SecurityState() SecurityState {
	connection.calls = append(connection.calls, "security")
	index := connection.stateIndex
	if index >= len(connection.states) {
		index = len(connection.states) - 1
	}
	connection.stateIndex++
	if index < 0 {
		return SecurityState{}
	}
	return connection.states[index]
}
func (connection *fakeConnection) ServiceBind(_ context.Context, reference string) (BindEvidence, error) {
	connection.calls = append(connection.calls, "service-bind")
	connection.credentialRef = reference
	return connection.serviceEvidence, connection.serviceErr
}
func (connection *fakeConnection) SearchUser(_ context.Context, request SearchRequest) ([]Entry, error) {
	connection.calls = append(connection.calls, "search")
	connection.search = request
	entries := make([]Entry, len(connection.entries))
	for index := range connection.entries {
		entries[index] = connection.entries[index].DefensiveCopy()
	}
	return entries, connection.searchErr
}
func (connection *fakeConnection) UserBind(_ context.Context, _ string, password *Password) (BindEvidence, error) {
	connection.calls = append(connection.calls, "user-bind")
	if connection.userErr != nil {
		return BindEvidence{}, connection.userErr
	}
	err := password.Use(func(value []byte) error {
		connection.passwordCopy = value
		if !bytes.Equal(value, connection.wantPassword) {
			return ErrInvalidCredential
		}
		return nil
	})
	return connection.userEvidence, err
}
func (connection *fakeConnection) Close() error {
	connection.calls = append(connection.calls, "close")
	return connection.closeErr
}

func TestLDAPProviderAuthenticatesWithEscapedFilterAndMinimizedIdentity(t *testing.T) {
	config := ldapConfiguration()
	entry := Entry{DN: `uid=alice\,admin,ou=people,dc=example,dc=test`, StableID: "550e8400-e29b-41d4-a716-446655440000",
		GroupStableIDs: []string{"550e8400-e29b-41d4-a716-446655440001", "550e8400-e29b-41d4-a716-446655440002"}, Enabled: true}
	provider, admission, transport, connection := providerFixture(t, config, entry)
	passwordBytes := []byte("correct directory password")
	password, _ := NewPassword(passwordBytes)
	passwordBytes[0] = 'X'
	defer password.Destroy()
	request := authenticationRequest(password)
	request.Login = `alice*)(objectClass=*)`
	result, err := provider.Authenticate(t.Context(), request)
	if err != nil || result.StableID != entry.StableID || result.ProviderID != config.ProviderID ||
		result.ConfigurationVersion != config.ConfigurationVersion || result.Plane != config.Plane ||
		result.Profile != identityprofile.IdentityLDAP || result.GroupIDKind != StableEntryUUID {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if len(admission.attempts) != 1 || admission.attempts[0].Login != request.Login || len(transport.connects) != 1 {
		t.Fatal("pre-bind admission or single endpoint use missing")
	}
	wantFilter := `(&(objectClass=inetOrgPerson)(uid=alice\2a\29\28objectClass=\2a\29))`
	if connection.search.Filter != wantFilter || connection.search.SizeLimit != 2 || connection.search.FollowReferrals ||
		connection.credentialRef != config.ServiceCredentialReference {
		t.Fatalf("unsafe search request=%+v", connection.search)
	}
	wantCalls := []string{"security", "service-bind", "security", "search", "security", "user-bind", "security", "close"}
	if !reflect.DeepEqual(connection.calls, wantCalls) {
		t.Fatalf("call order=%v", connection.calls)
	}
	if !allZero(connection.passwordCopy) {
		t.Fatal("transport password copy was not cleared")
	}
	body, _ := json.Marshal(struct {
		Request Request `json:"request"`
		Result  Result  `json:"result"`
	}{request, result})
	for _, forbidden := range []string{"correct directory password", entry.DN, request.Login, "organization-admin", "security-analyst"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("serialized authentication data contains %q", forbidden)
		}
	}
	result.GroupStableIDs[0] = "changed"
	if entry.GroupStableIDs[0] == "changed" {
		t.Fatal("result shares transport entry state")
	}
}

func TestActiveDirectoryRequiresChannelBindingAndStableIdentifiers(t *testing.T) {
	config := adConfiguration()
	entry := Entry{DN: `CN=Alice Smith,OU=People,DC=example,DC=test`, StableID: "550e8400-e29b-41d4-a716-446655440010",
		GroupStableIDs: []string{"S-1-5-21-1000-1001-1002-500"}, Enabled: true}
	provider, _, _, connection := providerFixture(t, config, entry)
	password, _ := NewPassword([]byte("correct directory password"))
	defer password.Destroy()
	result, err := provider.Authenticate(t.Context(), authenticationRequest(password))
	if err != nil || result.StableIDKind != StableObjectGUID || result.GroupIDKind != StableObjectSID {
		t.Fatalf("AD result=%+v error=%v", result, err)
	}
	connection.serviceEvidence.ChannelBindingVerified = false
	connection.calls = nil
	if _, err := provider.Authenticate(t.Context(), authenticationRequest(password)); !errors.Is(err, ErrUnavailable) || !containsCall(connection.calls, "service-bind") || containsCall(connection.calls, "search") {
		t.Fatal("AD service channel-binding denial reached directory search")
	}
	connection.serviceEvidence.ChannelBindingVerified = true
	connection.userEvidence.ChannelBindingVerified = false
	connection.calls = nil
	if _, err := provider.Authenticate(t.Context(), authenticationRequest(password)); !errors.Is(err, ErrUnavailable) || !containsCall(connection.calls, "user-bind") {
		t.Fatal("AD user channel-binding denial was accepted")
	}
}

func TestConfigurationRejectsUnsafeOrAmbiguousDirectoryAuthority(t *testing.T) {
	valid := ldapConfiguration()
	mutations := map[string]func(*Configuration){
		"profile mismatch": func(value *Configuration) { value.Profile = identityprofile.IdentityActiveDirectory },
		"plane":            func(value *Configuration) { value.Plane = "PUBLIC_ADMIN" },
		"plaintext":        func(value *Configuration) { value.Endpoint = "ldap://ldap.example.test:389" },
		"userinfo":         func(value *Configuration) { value.Endpoint = "ldaps://user@ldap.example.test:636" },
		"IP endpoint":      func(value *Configuration) { value.Endpoint, value.ServerName = "ldaps://192.0.2.1:636", "192.0.2.1" },
		"implicit port":    func(value *Configuration) { value.Endpoint = "ldaps://ldap.example.test" },
		"host mismatch":    func(value *Configuration) { value.ServerName = "other.example.test" },
		"trust body":       func(value *Configuration) { value.TrustReference = "-----BEGIN CERTIFICATE-----" },
		"credential body":  func(value *Configuration) { value.ServiceCredentialReference = "password-value" },
		"bad base":         func(value *Configuration) { value.BaseDN = `dc=example,` },
		"filter attribute": func(value *Configuration) { value.LoginAttribute = `uid)(objectClass=*` },
		"stable attribute": func(value *Configuration) { value.StableIDAttribute = "mail" },
		"group strategy":   func(value *Configuration) { value.GroupStrategy = GroupsADTokenSID },
		"TLS profile":      func(value *Configuration) { value.TLSProfile = "legacy" },
		"group limit":      func(value *Configuration) { value.MaximumGroups = 0 },
		"timeout":          func(value *Configuration) { value.OperationTimeoutSeconds = 16 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			if ValidateConfiguration(candidate) == nil {
				t.Fatal("unsafe directory configuration accepted")
			}
		})
	}
}

func TestConfigurationParserIsExactAndBounded(t *testing.T) {
	body, err := json.Marshal(ldapConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseConfiguration(body)
	if err != nil || !reflect.DeepEqual(parsed, ldapConfiguration()) {
		t.Fatalf("parsed=%+v error=%v", parsed, err)
	}
	valid := string(body)
	for name, changed := range map[string]string{
		"unknown":    strings.Replace(valid, `"schema_version":`, `"unknown":true,"schema_version":`, 1),
		"duplicate":  strings.Replace(valid, `"provider_id":`, `"provider_id":"other","provider_id":`, 1),
		"case alias": strings.Replace(valid, `"provider_id":`, `"PROVIDER_ID":`, 1),
		"trailing":   valid + `{}`,
		"missing":    strings.Replace(valid, `"server_name":"ldap.example.test",`, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if changed == valid {
				t.Fatal("fixture did not change")
			}
			if _, err := ParseConfiguration([]byte(changed)); err == nil {
				t.Fatal("ambiguous directory configuration accepted")
			}
		})
	}
	if _, err := ParseConfiguration(make([]byte, MaximumConfigurationBytes+1)); err == nil {
		t.Fatal("oversized directory configuration accepted")
	}
}

func TestProviderConstructionAndCancellationRejectSubstitutedAuthority(t *testing.T) {
	config := ldapConfiguration()
	connection := &fakeConnection{states: []SecurityState{secureState(config)}}
	transport := &fakeTransport{config: config, connect: connection}
	transport.config.ProviderID = "other-provider"
	if provider, err := New(config, &fakeAdmission{}, transport); err == nil || provider != nil {
		t.Fatal("substituted transport descriptor accepted")
	}
	provider, admission, _, _ := providerFixture(t, config, Entry{})
	password, _ := NewPassword([]byte("correct directory password"))
	defer password.Destroy()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := provider.Authenticate(ctx, authenticationRequest(password)); !errors.Is(err, ErrUnauthenticated) || len(admission.attempts) != 0 {
		t.Fatal("cancelled request reached admission")
	}
}

func TestAuthenticationFailsClosedAtEveryDirectoryBoundary(t *testing.T) {
	config := ldapConfiguration()
	validEntry := Entry{DN: `uid=alice,ou=people,dc=example,dc=test`, StableID: "550e8400-e29b-41d4-a716-446655440000", Enabled: true}
	for _, testCase := range []struct {
		name       string
		mutate     func(*fakeAdmission, *fakeTransport, *fakeConnection)
		want       error
		noUserBind bool
	}{
		{"admission", func(a *fakeAdmission, _ *fakeTransport, _ *fakeConnection) {
			a.err = errors.New("raw admission canary")
		}, ErrUnauthenticated, true},
		{"connect", func(_ *fakeAdmission, t *fakeTransport, _ *fakeConnection) { t.err = errors.New("raw connect canary") }, ErrUnavailable, true},
		{"unencrypted", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			state := secureState(config)
			state.Encrypted = false
			c.states = []SecurityState{state}
		}, ErrUnavailable, true},
		{"weak TLS", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			state := secureState(config)
			state.TLSVersion = "TLS1.0"
			c.states = []SecurityState{state}
		}, ErrUnavailable, true},
		{"wrong trust", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			state := secureState(config)
			state.TrustReference = "trust:other:v1"
			c.states = []SecurityState{state}
		}, ErrUnavailable, true},
		{"service bind", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			c.serviceErr = errors.New("service secret canary")
		}, ErrUnavailable, true},
		{"post-bind downgrade", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			bad := secureState(config)
			bad.IntegrityProtected = false
			c.states = []SecurityState{secureState(config), bad}
		}, ErrUnavailable, true},
		{"search", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) { c.searchErr = errors.New("search canary") }, ErrUnavailable, true},
		{"zero entries", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) { c.entries = nil }, ErrUnauthenticated, true},
		{"multiple entries", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			c.entries = []Entry{validEntry, validEntry}
		}, ErrUnauthenticated, true},
		{"disabled", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) { c.entries[0].Enabled = false }, ErrUnauthenticated, true},
		{"bad stable ID", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			c.entries[0].StableID = "mutable-username"
		}, ErrUnauthenticated, true},
		{"duplicate groups", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			c.entries[0].GroupStableIDs = []string{"550e8400-e29b-41d4-a716-446655440001", "550e8400-e29b-41d4-a716-446655440001"}
		}, ErrUnauthenticated, true},
		{"invalid password", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) { c.userErr = ErrInvalidCredential }, ErrUnauthenticated, false},
		{"user bind outage", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			c.userErr = errors.New("user bind canary")
		}, ErrUnavailable, false},
		{"post-user downgrade", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) {
			bad := secureState(config)
			bad.ServerName = "other.example.test"
			c.states = []SecurityState{secureState(config), secureState(config), secureState(config), bad}
		}, ErrUnavailable, false},
		{"close", func(_ *fakeAdmission, _ *fakeTransport, c *fakeConnection) { c.closeErr = errors.New("close canary") }, ErrUnavailable, false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			provider, admission, transport, connection := providerFixture(t, config, validEntry)
			testCase.mutate(admission, transport, connection)
			password, _ := NewPassword([]byte("correct directory password"))
			defer password.Destroy()
			_, err := provider.Authenticate(t.Context(), authenticationRequest(password))
			if !errors.Is(err, testCase.want) || strings.Contains(err.Error(), "canary") {
				t.Fatalf("error=%v want=%v", err, testCase.want)
			}
			if testCase.noUserBind && containsCall(connection.calls, "user-bind") {
				t.Fatal("closed boundary reached user bind")
			}
			if testCase.name != "admission" && testCase.name != "connect" && !containsCall(connection.calls, "close") {
				t.Fatal("directory connection was not closed")
			}
			if len(transport.connects) > 1 {
				t.Fatal("directory failure selected fallback endpoint")
			}
		})
	}
}

func TestPasswordIsCopiedRedactedAndDestroyed(t *testing.T) {
	input := []byte("directory secret")
	password, err := NewPassword(input)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = 'X'
	if password.String() != "[REDACTED]" || password.GoString() != "[REDACTED]" {
		t.Fatal("password formatter exposes material")
	}
	var observed []byte
	if err := password.Use(func(value []byte) error { observed = append([]byte(nil), value...); return nil }); err != nil || string(observed) != "directory secret" {
		t.Fatal("password ownership is not isolated")
	}
	if _, err := json.Marshal(password); err == nil {
		t.Fatal("password serialized")
	}
	password.Destroy()
	if password.Use(func([]byte) error { return nil }) == nil {
		t.Fatal("destroyed password remained usable")
	}
	if empty, err := NewPassword(nil); err == nil || empty != nil {
		t.Fatal("empty password accepted")
	}
}

func TestRequestRejectsEmptyDestroyedOrMalformedAuthenticationInputBeforeAdmission(t *testing.T) {
	config := ldapConfiguration()
	provider, admission, transport, _ := providerFixture(t, config, Entry{})
	password, _ := NewPassword([]byte("temporary"))
	password.Destroy()
	for _, request := range []Request{
		{SchemaVersion: SchemaVersion, RequestID: "request", Login: "alice", SourceDigest: strings.Repeat("0", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)},
		{SchemaVersion: SchemaVersion, RequestID: "request", Login: "alice", Password: password, SourceDigest: strings.Repeat("0", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)},
		{SchemaVersion: SchemaVersion, RequestID: "request", Login: " alice ", Password: password, SourceDigest: strings.Repeat("0", 96), RequestedAt: time.Now().UTC().Truncate(time.Second)},
	} {
		if _, err := provider.Authenticate(t.Context(), request); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal("invalid authentication input did not close generically")
		}
	}
	if len(admission.attempts) != 0 || len(transport.connects) != 0 {
		t.Fatal("invalid authentication reached admission or directory")
	}
}

func TestFilterAndDNValidationAreConservative(t *testing.T) {
	escaped, err := EscapeFilterValue("a*(b)\\c")
	if err != nil || escaped != `a\2a\28b\29\5cc` {
		t.Fatalf("escaped=%q error=%v", escaped, err)
	}
	for _, invalid := range []string{"", " leading", "trailing ", "bad\x00value"} {
		if _, err := EscapeFilterValue(invalid); err == nil {
			t.Fatalf("unsafe filter value %q accepted", invalid)
		}
	}
	for _, valid := range []string{`uid=alice,ou=people,dc=example,dc=test`, `cn=Last\, First,ou=people,dc=example,dc=test`} {
		if !validDN(valid) {
			t.Fatalf("valid DN %q rejected", valid)
		}
	}
	for _, invalid := range []string{`uid=alice,`, `=alice,dc=test`, `uid= alice,dc=test`, `uid=alice+cn=admin,dc=test`, `uid=alice\q,dc=test`} {
		if validDN(invalid) {
			t.Fatalf("unsafe DN %q accepted", invalid)
		}
	}
	for _, invalid := range []string{"S-1-05-21-1", "S-1-5-021-1", "S-1-281474976710656-1", "S-1-5-4294967296", "S-2-5-21"} {
		if validStableID(StableObjectSID, invalid) {
			t.Fatalf("noncanonical SID %q accepted", invalid)
		}
	}
	if validDN(`uid=alice\00,dc=test`) {
		t.Fatal("control-byte DN escape accepted")
	}
}

func providerFixture(t *testing.T, config Configuration, entry Entry) (*Provider, *fakeAdmission, *fakeTransport, *fakeConnection) {
	t.Helper()
	bindEvidence := BindEvidence{ChannelBindingVerified: config.Kind == KindActiveDirectory}
	connection := &fakeConnection{states: []SecurityState{secureState(config)}, entries: []Entry{entry},
		serviceEvidence: bindEvidence, userEvidence: bindEvidence, wantPassword: []byte("correct directory password")}
	admission := &fakeAdmission{}
	transport := &fakeTransport{config: config, connect: connection}
	provider, err := New(config, admission, transport)
	if err != nil {
		t.Fatal(err)
	}
	return provider, admission, transport, connection
}

func ldapConfiguration() Configuration {
	return Configuration{SchemaVersion: SchemaVersion, OrganizationID: "org-001", ProviderID: "corporate-ldap", ConfigurationVersion: 1,
		Profile: identityprofile.IdentityLDAP, Plane: identityprofile.PlaneUser, Kind: KindLDAP,
		Endpoint: "ldaps://ldap.example.test:636", Transport: TransportLDAPS, TLSProfile: TLSProfileVersion,
		ServerName: "ldap.example.test", TrustReference: "trust:corporate-ldap:v1",
		ServiceCredentialReference: "custody:corporate-ldap-bind:v1", BaseDN: "ou=people,dc=example,dc=test",
		LoginAttribute: "uid", UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID", StableIDKind: StableEntryUUID,
		GroupStrategy: GroupsLDAPEntryUUID, MaximumGroups: 64, OperationTimeoutSeconds: 5}
}

func adConfiguration() Configuration {
	config := ldapConfiguration()
	config.ProviderID, config.Profile, config.Kind = "corporate-ad", identityprofile.IdentityActiveDirectory, KindActiveDirectory
	config.Endpoint, config.ServerName = "ldap://dc01.example.test:389", "dc01.example.test"
	config.Transport, config.TrustReference = TransportStartTLS, "trust:corporate-ad:v1"
	config.ServiceCredentialReference, config.BaseDN = "custody:corporate-ad-bind:v1", "ou=People,dc=example,dc=test"
	config.LoginAttribute, config.UserObjectClass = "userPrincipalName", "user"
	config.StableIDAttribute, config.StableIDKind, config.GroupStrategy = "objectGUID", StableObjectGUID, GroupsADTokenSID
	return config
}

func secureState(config Configuration) SecurityState {
	return SecurityState{Encrypted: true, IntegrityProtected: true, TLSVersion: TLS13, ServerName: config.ServerName,
		TrustReference: config.TrustReference}
}

func authenticationRequest(password *Password) Request {
	return Request{SchemaVersion: SchemaVersion, RequestID: "directory-login-001", Login: "alice@example.test", Password: password,
		SourceDigest: strings.Repeat("a", 96), RequestedAt: time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)}
}

func containsCall(calls []string, want string) bool {
	for _, call := range calls {
		if call == want {
			return true
		}
	}
	return false
}

func allZero(value []byte) bool {
	for _, item := range value {
		if item != 0 {
			return false
		}
	}
	return true
}
