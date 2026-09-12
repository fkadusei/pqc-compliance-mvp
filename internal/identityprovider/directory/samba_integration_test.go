//go:build samba_integration

package directory

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	ldap "github.com/example/pqcscan/internal/thirdparty/go-ldap-v3"
)

func TestSambaADBinaryIdentifiersUPNAndNestedGroups(t *testing.T) {
	upn := sambaConfiguration("userPrincipalName", 32)
	upnEntry, connection := sambaLookup(t, upn, "alice@pqcscan.test")
	defer connection.Close()
	if upnEntry.StableID == "" || upnEntry.Enabled == false || len(upnEntry.GroupStableIDs) < 3 {
		t.Fatalf("incomplete AD-compatible projection: %+v", upnEntry)
	}
	wanted := []string{
		sambaGroupSID(t, connection, "portfolio-viewers"),
		sambaGroupSID(t, connection, "crypto-reviewers"),
		sambaGroupSID(t, connection, "security-analysts"),
	}
	for _, identifier := range wanted {
		if index := sort.SearchStrings(upnEntry.GroupStableIDs, identifier); index == len(upnEntry.GroupStableIDs) || upnEntry.GroupStableIDs[index] != identifier {
			t.Fatalf("tokenGroups omitted direct or nested group SID %q: %v", identifier, upnEntry.GroupStableIDs)
		}
	}

	sam := sambaConfiguration("sAMAccountName", 32)
	samEntry, samConnection := sambaLookup(t, sam, "alice")
	defer samConnection.Close()
	if samEntry.StableID != upnEntry.StableID || !reflect.DeepEqual(samEntry.GroupStableIDs, upnEntry.GroupStableIDs) {
		t.Fatalf("UPN and sAMAccountName projected different authority: upn=%+v sam=%+v", upnEntry, samEntry)
	}

	limited := sambaConfiguration("userPrincipalName", 2)
	_, limitedConnection := sambaConnectAndBind(t, limited, sambaTrustSource(limited.TrustReference))
	defer limitedConnection.Close()
	_, err := limitedConnection.SearchUser(context.Background(), sambaSearchRequest(limited, "alice@pqcscan.test"))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("tokenGroups overflow error=%v", err)
	}
}

func TestSambaADCompatibilityTrustAndOutageClose(t *testing.T) {
	config := sambaConfiguration("userPrincipalName", 32)
	wrongTrust := sambaTrustSource(config.TrustReference)
	wrongTrust.path = sambaRequiredEnvironment(t, "PQC_SAMBA_WRONG_CA_FILE")
	transport := sambaTransport(config, wrongTrust)
	if _, err := transport.Connect(context.Background(), sambaConnectionRequest(config)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("wrong trust error=%v", err)
	}

	if os.Getenv("PQC_SAMBA_EXPECT_OUTAGE") != "true" {
		return
	}
	transport = sambaTransport(config, sambaTrustSource(config.TrustReference))
	if _, err := transport.Connect(context.Background(), sambaConnectionRequest(config)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("outage error=%v", err)
	}
}

func sambaLookup(t *testing.T, config Configuration, login string) (Entry, *ldapConnection) {
	t.Helper()
	_, connection := sambaConnectAndBind(t, config, sambaTrustSource(config.TrustReference))
	entries, err := connection.SearchUser(context.Background(), sambaSearchRequest(config, login))
	if err != nil || len(entries) != 1 {
		connection.Close()
		t.Fatalf("AD-compatible search entries=%+v error=%v", entries, err)
	}
	return entries[0], connection
}

func sambaConnectAndBind(t *testing.T, config Configuration, trust sambaFileTrustSource) (BindEvidence, *ldapConnection) {
	t.Helper()
	transport := sambaTransport(config, trust)
	connected, err := transport.Connect(context.Background(), sambaConnectionRequest(config))
	if err != nil {
		t.Fatalf("connect failed closed at stage %s", sambaConnectionDiagnostic(config))
	}
	connection, ok := connected.(*ldapConnection)
	if !ok {
		connected.Close()
		t.Fatal("unexpected compatibility connection type")
	}
	evidence, err := connection.ServiceBind(context.Background(), config.ServiceCredentialReference)
	if err != nil {
		connection.Close()
		t.Fatalf("service bind: %v", err)
	}
	if evidence.ChannelBindingVerified {
		connection.Close()
		t.Fatal("simple bind incorrectly claimed AD channel binding")
	}
	return evidence, connection
}

func sambaConnectionDiagnostic(config Configuration) string {
	value, err := os.ReadFile(os.Getenv("PQC_SAMBA_CA_FILE"))
	if err != nil {
		return "PUBLIC_CA_READ"
	}
	roots, err := parseTrustBundle(value)
	clear(value)
	if err != nil {
		return "PUBLIC_CA_PARSE"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(os.Getenv("PQC_SAMBA_DIAL_HOST"), os.Getenv("PQC_SAMBA_LDAPS_PORT")))
	if err != nil {
		return "TCP_CONNECT"
	}
	secure := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		ServerName: config.ServerName, RootCAs: roots, Renegotiation: tls.RenegotiateNever})
	if err := secure.HandshakeContext(ctx); err != nil {
		secure.Close()
		return "TLS_HANDSHAKE"
	}
	client := ldap.NewConn(secure, true)
	client.Start()
	defer client.Close()
	state, ok := client.TLSConnectionState()
	if !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 || state.ServerName != config.ServerName {
		return "LDAP_TLS_STATE"
	}
	return "ADAPTER_POST_TLS"
}

func sambaTransport(config Configuration, trust sambaFileTrustSource) *LDAPTransport {
	return &LDAPTransport{config: config, trust: trust,
		credentials: sambaFileCredentialSource{reference: config.ServiceCredentialReference,
			bindDN: "CN=pqcscan-service,CN=Users,DC=pqcscan,DC=test",
			path:   os.Getenv("PQC_SAMBA_SERVICE_PASSWORD_FILE")},
		dialer: sambaExactDialer{expected: "dc01.pqcscan.test:" + os.Getenv("PQC_SAMBA_LDAPS_PORT"),
			target: net.JoinHostPort(os.Getenv("PQC_SAMBA_DIAL_HOST"), os.Getenv("PQC_SAMBA_LDAPS_PORT"))}}
}

func sambaConfiguration(loginAttribute string, maximumGroups uint16) Configuration {
	return Configuration{SchemaVersion: SchemaVersion, OrganizationID: "org-samba-test", ProviderID: "provider-samba-test",
		ConfigurationVersion: 1, Profile: identityprofile.IdentityActiveDirectory, Plane: identityprofile.PlaneUser,
		Kind: KindActiveDirectory, Endpoint: "ldaps://dc01.pqcscan.test:" + os.Getenv("PQC_SAMBA_LDAPS_PORT"),
		Transport: TransportLDAPS, TLSProfile: TLSProfileVersion, ServerName: "dc01.pqcscan.test",
		TrustReference: "trust:samba-test-ca:v1", ServiceCredentialReference: "custody:samba-test-service:v1",
		BaseDN: "CN=Users,DC=pqcscan,DC=test", LoginAttribute: loginAttribute, UserObjectClass: "user",
		StableIDAttribute: "objectGUID", StableIDKind: StableObjectGUID, GroupStrategy: GroupsADTokenSID,
		MaximumGroups: maximumGroups, OperationTimeoutSeconds: 8}
}

func sambaConnectionRequest(config Configuration) ConnectionRequest {
	return ConnectionRequest{Endpoint: config.Endpoint, Transport: config.Transport, TLSProfile: config.TLSProfile,
		ServerName: config.ServerName, TrustReference: config.TrustReference}
}

func sambaSearchRequest(config Configuration, login string) SearchRequest {
	filter, err := userFilter(config, login)
	if err != nil {
		panic(err)
	}
	return SearchRequest{BaseDN: config.BaseDN, Login: login, Filter: filter, StableIDAttribute: config.StableIDAttribute,
		GroupStrategy: config.GroupStrategy, SizeLimit: 2, FollowReferrals: false}
}

func sambaGroupSID(t *testing.T, connection *ldapConnection, name string) string {
	t.Helper()
	escaped, err := EscapeFilterValue(name)
	if err != nil {
		t.Fatal(err)
	}
	var identifier string
	err = connection.operation(context.Background(), func() error {
		request := ldap.NewSearchRequest(connection.config.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2,
			int(connection.config.OperationTimeoutSeconds), false, "(&(objectClass=group)(sAMAccountName="+escaped+"))", []string{"objectSid"}, nil)
		request.EnforceSizeLimit = true
		result, err := connection.client.Search(request)
		if err != nil || len(result.Referrals) != 0 || len(result.Entries) != 1 || result.Entries[0] == nil {
			return ErrUnavailable
		}
		values := result.Entries[0].GetEqualFoldRawAttributeValues("objectSid")
		if len(values) != 1 {
			return ErrUnavailable
		}
		identifier, err = canonicalObjectSID(values[0])
		return err
	})
	if err != nil {
		t.Fatalf("resolve group %q: %v", name, err)
	}
	return identifier
}

type sambaExactDialer struct{ expected, target string }

func (dialer sambaExactDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" || address != dialer.expected || dialer.target == ":" {
		return nil, errors.New("test dial authority mismatch")
	}
	return (&net.Dialer{}).DialContext(ctx, network, dialer.target)
}

type sambaFileTrustSource struct{ reference, path string }

func sambaTrustSource(reference string) sambaFileTrustSource {
	return sambaFileTrustSource{reference: reference, path: os.Getenv("PQC_SAMBA_CA_FILE")}
}

func (source sambaFileTrustSource) ResolveDirectoryTrust(_ context.Context, reference string) (TrustBundle, error) {
	if reference != source.reference || source.path == "" {
		return TrustBundle{}, errors.New("test trust authority mismatch")
	}
	value, err := os.ReadFile(source.path)
	if err != nil {
		return TrustBundle{}, err
	}
	return TrustBundle{Reference: source.reference, CertificatesPEM: value}, nil
}

type sambaFileCredentialSource struct{ reference, bindDN, path string }

func (source sambaFileCredentialSource) UseDirectoryServiceCredential(_ context.Context, reference string, use func(string, []byte) error) error {
	if reference != source.reference || source.path == "" || use == nil {
		return errors.New("test credential authority mismatch")
	}
	value, err := os.ReadFile(source.path)
	if err != nil {
		return err
	}
	if len(value) > 0 && value[len(value)-1] == '\n' {
		value = value[:len(value)-1]
	}
	if len(value) > 0 && value[len(value)-1] == '\r' {
		value = value[:len(value)-1]
	}
	defer clear(value)
	if len(value) == 0 || len(value) > MaximumPassword {
		return errors.New("test credential is invalid")
	}
	return use(source.bindDN, value)
}

func sambaRequiredEnvironment(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required", name)
	}
	return value
}
