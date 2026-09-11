package directory

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"reflect"
	"sort"
	"sync"
	"time"

	ldap "github.com/example/pqcscan/internal/thirdparty/go-ldap-v3"
)

const (
	maximumTrustBundleBytes = 64 << 10
	maximumTrustAnchors     = 16
)

// TrustBundle is public certificate material returned by a governed trust
// source. Reference must identify the exact requested version.
type TrustBundle struct {
	Reference       string
	CertificatesPEM []byte
}

// TrustSource resolves public trust material. Implementations must not return
// private-key material or silently select a different trust version.
type TrustSource interface {
	ResolveDirectoryTrust(context.Context, string) (TrustBundle, error)
}

// ServiceCredentialSource keeps the service bind identity and password behind
// a purpose-specific custody callback. Implementations must provide a temporary
// password byte slice and clear it immediately after the callback returns.
type ServiceCredentialSource interface {
	UseDirectoryServiceCredential(context.Context, string, func(bindDN string, password []byte) error) error
}

type contextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type ldapClient interface {
	Bind(string, string) error
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	TLSConnectionState() (tls.ConnectionState, bool)
	SetTimeout(time.Duration)
	Close() error
}

// LDAPTransport is the concrete generic LDAP wire adapter. Active Directory is
// intentionally rejected until its signing, channel-binding, binary identifier
// and nested-group behavior has a separately qualified adapter.
type LDAPTransport struct {
	config      Configuration
	trust       TrustSource
	credentials ServiceCredentialSource
	dialer      contextDialer
}

func NewLDAPTransport(config Configuration, trust TrustSource, credentials ServiceCredentialSource) (*LDAPTransport, error) {
	return newLDAPTransport(config, trust, credentials, &net.Dialer{})
}

func newLDAPTransport(config Configuration, trust TrustSource, credentials ServiceCredentialSource, dialer contextDialer) (*LDAPTransport, error) {
	if ValidateConfiguration(config) != nil || config.Kind != KindLDAP || trust == nil || credentials == nil || dialer == nil {
		return nil, ErrInvalidContract
	}
	return &LDAPTransport{config: config, trust: trust, credentials: credentials, dialer: dialer}, nil
}

func (transport *LDAPTransport) Descriptor() Configuration {
	if transport == nil {
		return Configuration{}
	}
	return transport.config
}

func (transport *LDAPTransport) Connect(ctx context.Context, request ConnectionRequest) (Connection, error) {
	if transport == nil || ctx == nil || ctx.Err() != nil || !reflect.DeepEqual(request, ConnectionRequest{
		Endpoint: transport.config.Endpoint, Transport: transport.config.Transport, TLSProfile: transport.config.TLSProfile,
		ServerName: transport.config.ServerName, TrustReference: transport.config.TrustReference,
	}) {
		return nil, ErrUnavailable
	}
	operation, cancel := context.WithTimeout(ctx, time.Duration(transport.config.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	ctx = operation
	bundle, err := transport.trust.ResolveDirectoryTrust(ctx, request.TrustReference)
	if err != nil || bundle.Reference != request.TrustReference {
		return nil, ErrUnavailable
	}
	roots, err := parseTrustBundle(bundle.CertificatesPEM)
	if err != nil {
		return nil, ErrUnavailable
	}
	tlsConfig := &tls.Config{
		MinVersion:    tls.VersionTLS12,
		MaxVersion:    tls.VersionTLS13,
		ServerName:    request.ServerName,
		RootCAs:       roots,
		Renegotiation: tls.RenegotiateNever,
	}
	parsed, err := url.Parse(request.Endpoint)
	if err != nil || parsed.Host == "" {
		return nil, ErrUnavailable
	}
	raw, err := transport.dialer.DialContext(ctx, "tcp", parsed.Host)
	if err != nil {
		return nil, ErrUnavailable
	}
	closeRaw := true
	defer func() {
		if closeRaw {
			_ = raw.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			return nil, ErrUnavailable
		}
	}

	var client *ldap.Conn
	switch request.Transport {
	case TransportLDAPS:
		secure := tls.Client(raw, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, ErrUnavailable
		}
		raw = secure
		client = ldap.NewConn(secure, true)
		client.Start()
	case TransportStartTLS:
		client = ldap.NewConn(raw, false)
		client.Start()
		client.SetTimeout(remainingTimeout(ctx, transport.config.OperationTimeoutSeconds))
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		if err := client.StartTLS(tlsConfig); err != nil {
			stop()
			_ = client.Close()
			return nil, ErrUnavailable
		}
		if !stop() && ctx.Err() != nil {
			_ = client.Close()
			return nil, ErrUnavailable
		}
	default:
		return nil, ErrUnavailable
	}
	client.SetTimeout(remainingTimeout(ctx, transport.config.OperationTimeoutSeconds))
	connection := &ldapConnection{config: transport.config, credentials: transport.credentials, client: client, network: raw}
	if !connection.securityStateLocked().Encrypted {
		_ = connection.Close()
		return nil, ErrUnavailable
	}
	closeRaw = false
	return connection, nil
}

type ldapConnection struct {
	mu          sync.Mutex
	config      Configuration
	credentials ServiceCredentialSource
	client      ldapClient
	network     net.Conn
	closed      bool
}

func (connection *ldapConnection) SecurityState() SecurityState {
	if connection == nil {
		return SecurityState{}
	}
	connection.mu.Lock()
	defer connection.mu.Unlock()
	return connection.securityStateLocked()
}

func (connection *ldapConnection) securityStateLocked() SecurityState {
	if connection.closed || connection.client == nil {
		return SecurityState{}
	}
	state, ok := connection.client.TLSConnectionState()
	if !ok || !state.HandshakeComplete || len(state.VerifiedChains) == 0 || state.ServerName != connection.config.ServerName {
		return SecurityState{}
	}
	version := TLSVersion("")
	switch state.Version {
	case tls.VersionTLS12:
		version = TLS12
	case tls.VersionTLS13:
		version = TLS13
	default:
		return SecurityState{}
	}
	return SecurityState{Encrypted: true, IntegrityProtected: true, TLSVersion: version,
		ServerName: connection.config.ServerName, TrustReference: connection.config.TrustReference}
}

func (connection *ldapConnection) ServiceBind(ctx context.Context, reference string) (BindEvidence, error) {
	if connection == nil || reference != connection.config.ServiceCredentialReference {
		return BindEvidence{}, ErrUnavailable
	}
	err := connection.operation(ctx, func() error {
		var callbackMu sync.Mutex
		active := true
		attempts := 0
		calls := 0
		var callbackResult error
		callback := func(bindDN string, password []byte) error {
			callbackMu.Lock()
			defer callbackMu.Unlock()
			defer clear(password)
			attempts++
			if !active || attempts != 1 {
				return ErrUnavailable
			}
			calls++
			if !validDN(bindDN) || len(password) < 1 || len(password) > MaximumPassword {
				callbackResult = ErrUnavailable
				return callbackResult
			}
			callbackResult = connection.bindLocked(bindDN, password)
			return callbackResult
		}
		sourceErr := connection.credentials.UseDirectoryServiceCredential(ctx, reference, callback)
		callbackMu.Lock()
		active = false
		valid := attempts == 1 && calls == 1 && callbackResult == nil
		callbackMu.Unlock()
		if sourceErr != nil || !valid {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return BindEvidence{}, ErrUnavailable
	}
	return BindEvidence{}, nil
}

func (connection *ldapConnection) UserBind(ctx context.Context, bindDN string, password *Password) (BindEvidence, error) {
	if connection == nil || !validDN(bindDN) || password == nil {
		return BindEvidence{}, ErrInvalidCredential
	}
	err := connection.operation(ctx, func() error {
		return password.Use(func(value []byte) error {
			return connection.bindLocked(bindDN, value)
		})
	})
	if errors.Is(err, ErrInvalidCredential) {
		return BindEvidence{}, ErrInvalidCredential
	}
	if err != nil {
		return BindEvidence{}, ErrUnavailable
	}
	return BindEvidence{}, nil
}

func (connection *ldapConnection) bindLocked(bindDN string, password []byte) error {
	if len(password) < 1 || len(password) > MaximumPassword {
		return ErrInvalidCredential
	}
	// go-ldap's simple-bind API requires a string. The conversion is scoped to
	// this synchronous call; neither value is retained by PQCScan or surfaced in
	// errors. The caller-owned byte copy is cleared by its custody boundary.
	credential := string(password)
	err := connection.client.Bind(bindDN, credential)
	credential = ""
	if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		return ErrInvalidCredential
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (connection *ldapConnection) SearchUser(ctx context.Context, request SearchRequest) ([]Entry, error) {
	if connection == nil {
		return nil, ErrUnavailable
	}
	expectedFilter, filterErr := userFilter(connection.config, request.Login)
	if request.BaseDN != connection.config.BaseDN || request.StableIDAttribute != connection.config.StableIDAttribute ||
		request.GroupStrategy != connection.config.GroupStrategy || request.SizeLimit != 2 || request.FollowReferrals ||
		filterErr != nil || request.Filter != expectedFilter {
		return nil, ErrUnavailable
	}
	var entries []Entry
	err := connection.operation(ctx, func() error {
		if connection.config.Kind == KindActiveDirectory {
			var err error
			entries, err = connection.searchActiveDirectoryUserLocked(request)
			return err
		}
		search := ldap.NewSearchRequest(request.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2,
			int(connection.config.OperationTimeoutSeconds), false, request.Filter,
			[]string{request.StableIDAttribute, "pwdAccountLockedTime"}, nil)
		search.EnforceSizeLimit = true
		result, err := connection.client.Search(search)
		if err != nil || len(result.Referrals) != 0 || !connection.securityStateLocked().Encrypted {
			return ErrUnavailable
		}
		if len(result.Entries) != 1 {
			entries = nonUniqueEntries(len(result.Entries))
			return nil
		}
		entries = make([]Entry, 0, len(result.Entries))
		for _, rawEntry := range result.Entries {
			if rawEntry == nil || !validDN(rawEntry.DN) {
				return ErrUnavailable
			}
			stableValues := rawEntry.GetEqualFoldAttributeValues(request.StableIDAttribute)
			if len(stableValues) != 1 || !validStableID(StableEntryUUID, stableValues[0]) {
				return ErrUnavailable
			}
			locked := rawEntry.GetEqualFoldAttributeValues("pwdAccountLockedTime")
			if len(locked) > 1 {
				return ErrUnavailable
			}
			groups := []string(nil)
			if len(locked) == 0 {
				groups, err = connection.searchGroupsLocked(rawEntry.DN)
				if err != nil {
					return err
				}
			}
			entries = append(entries, Entry{DN: rawEntry.DN, StableID: stableValues[0],
				GroupStableIDs: groups, Enabled: len(locked) == 0})
		}
		return nil
	})
	if err != nil {
		return nil, ErrUnavailable
	}
	return entries, nil
}

func nonUniqueEntries(count int) []Entry {
	if count == 0 {
		return nil
	}
	// Callers need only distinguish zero/one/multiple; never mirror an
	// untrusted server-controlled count into another allocation.
	return make([]Entry, 2)
}

func (connection *ldapConnection) searchGroupsLocked(memberDN string) ([]string, error) {
	escaped, err := EscapeFilterValue(memberDN)
	if err != nil {
		return nil, ErrUnavailable
	}
	limit := int(connection.config.MaximumGroups) + 1
	request := ldap.NewSearchRequest(connection.config.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit,
		int(connection.config.OperationTimeoutSeconds), false,
		"(|(member="+escaped+")(uniqueMember="+escaped+"))", []string{"entryUUID"}, nil)
	request.EnforceSizeLimit = true
	result, err := connection.client.Search(request)
	if err != nil || len(result.Referrals) != 0 || len(result.Entries) > int(connection.config.MaximumGroups) ||
		!connection.securityStateLocked().Encrypted {
		return nil, ErrUnavailable
	}
	groups := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		if entry == nil {
			return nil, ErrUnavailable
		}
		values := entry.GetEqualFoldAttributeValues("entryUUID")
		if len(values) != 1 || !validStableID(StableEntryUUID, values[0]) {
			return nil, ErrUnavailable
		}
		groups = append(groups, values[0])
	}
	sort.Strings(groups)
	for index := 1; index < len(groups); index++ {
		if groups[index-1] == groups[index] {
			return nil, ErrUnavailable
		}
	}
	return groups, nil
}

func (connection *ldapConnection) operation(ctx context.Context, function func() error) error {
	if ctx == nil || function == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	operation, cancel := context.WithTimeout(ctx, time.Duration(connection.config.OperationTimeoutSeconds)*time.Second)
	defer cancel()
	ctx = operation
	connection.mu.Lock()
	defer connection.mu.Unlock()
	if connection.closed || connection.client == nil || connection.network == nil {
		return ErrUnavailable
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.network.SetDeadline(deadline); err != nil {
			return ErrUnavailable
		}
	}
	connection.client.SetTimeout(remainingTimeout(ctx, connection.config.OperationTimeoutSeconds))
	stop := context.AfterFunc(ctx, func() { _ = connection.network.Close() })
	defer stop()
	if err := function(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

func (connection *ldapConnection) Close() error {
	if connection == nil {
		return ErrUnavailable
	}
	connection.mu.Lock()
	defer connection.mu.Unlock()
	if connection.closed {
		return nil
	}
	connection.closed = true
	if connection.client == nil {
		return ErrUnavailable
	}
	if err := connection.client.Close(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func parseTrustBundle(value []byte) (*x509.CertPool, error) {
	if len(value) < 1 || len(value) > maximumTrustBundleBytes {
		return nil, ErrInvalidContract
	}
	pool := x509.NewCertPool()
	seen := map[string]struct{}{}
	count := 0
	rest := append([]byte(nil), value...)
	defer clear(rest)
	for len(bytes.TrimSpace(rest)) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, ErrInvalidContract
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.BasicConstraintsValid || !certificate.IsCA ||
			certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, ErrInvalidContract
		}
		identity := string(certificate.Raw)
		if _, exists := seen[identity]; exists {
			return nil, ErrInvalidContract
		}
		seen[identity] = struct{}{}
		pool.AddCert(certificate)
		count++
		if count > maximumTrustAnchors {
			return nil, ErrInvalidContract
		}
		rest = remaining
	}
	if count == 0 {
		return nil, ErrInvalidContract
	}
	return pool, nil
}

func remainingTimeout(ctx context.Context, configured uint8) time.Duration {
	timeout := time.Duration(configured) * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining > 0 && remaining < timeout {
			timeout = remaining
		}
	}
	if timeout <= 0 {
		return time.Nanosecond
	}
	return timeout
}
