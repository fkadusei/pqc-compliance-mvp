package directory

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

type Admission interface {
	AdmitDirectoryAuthentication(context.Context, Attempt) error
}

type Transport interface {
	Descriptor() Configuration
	Connect(context.Context, ConnectionRequest) (Connection, error)
}

type Connection interface {
	SecurityState() SecurityState
	ServiceBind(context.Context, string) (BindEvidence, error)
	SearchUser(context.Context, SearchRequest) ([]Entry, error)
	UserBind(context.Context, string, *Password) (BindEvidence, error)
	Close() error
}

type Provider struct {
	config    Configuration
	admission Admission
	transport Transport
}

func New(config Configuration, admission Admission, transport Transport) (*Provider, error) {
	if ValidateConfiguration(config) != nil || admission == nil || transport == nil {
		return nil, ErrInvalidContract
	}
	descriptor := transport.Descriptor()
	if ValidateConfiguration(descriptor) != nil || !reflect.DeepEqual(config, descriptor) {
		return nil, ErrInvalidContract
	}
	return &Provider{config: config, admission: admission, transport: transport}, nil
}

func (provider *Provider) Configuration() Configuration {
	if provider == nil {
		return Configuration{}
	}
	return provider.config
}

func (provider *Provider) Authenticate(ctx context.Context, request Request) (Result, error) {
	if provider == nil || ctx.Err() != nil || ValidateRequest(request) != nil {
		return Result{}, ErrUnauthenticated
	}
	attempt := Attempt{OrganizationID: provider.config.OrganizationID, ProviderID: provider.config.ProviderID,
		RequestID: request.RequestID, Login: request.Login, SourceDigest: request.SourceDigest, RequestedAt: request.RequestedAt}
	if err := provider.admission.AdmitDirectoryAuthentication(ctx, attempt); err != nil {
		return Result{}, ErrUnauthenticated
	}
	filter, err := userFilter(provider.config, request.Login)
	if err != nil {
		return Result{}, ErrUnauthenticated
	}
	timeout := time.Duration(provider.config.OperationTimeoutSeconds) * time.Second
	operation, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	connection, err := provider.transport.Connect(operation, ConnectionRequest{Endpoint: provider.config.Endpoint,
		Transport: provider.config.Transport, TLSProfile: provider.config.TLSProfile,
		ServerName: provider.config.ServerName, TrustReference: provider.config.TrustReference})
	if err != nil || connection == nil {
		return Result{}, ErrUnavailable
	}
	closed := false
	defer func() {
		if !closed {
			_ = connection.Close()
		}
	}()
	if !provider.secure(connection.SecurityState()) {
		return Result{}, ErrUnavailable
	}
	serviceBind, err := connection.ServiceBind(operation, provider.config.ServiceCredentialReference)
	if err != nil || !provider.secure(connection.SecurityState()) || !provider.bindSecure(serviceBind) {
		return Result{}, ErrUnavailable
	}
	entries, err := connection.SearchUser(operation, SearchRequest{BaseDN: provider.config.BaseDN, Login: request.Login, Filter: filter,
		StableIDAttribute: provider.config.StableIDAttribute, GroupStrategy: provider.config.GroupStrategy,
		SizeLimit: 2, FollowReferrals: false})
	if err != nil || !provider.secure(connection.SecurityState()) {
		return Result{}, ErrUnavailable
	}
	if len(entries) != 1 || !provider.validEntry(entries[0]) || !entries[0].Enabled {
		return Result{}, ErrUnauthenticated
	}
	entry := entries[0].DefensiveCopy()
	userBind, err := connection.UserBind(operation, entry.DN, request.Password)
	if err != nil {
		if errors.Is(err, ErrInvalidCredential) {
			return Result{}, ErrUnauthenticated
		}
		return Result{}, ErrUnavailable
	}
	if !provider.secure(connection.SecurityState()) || operation.Err() != nil {
		return Result{}, ErrUnavailable
	}
	if !provider.bindSecure(userBind) {
		return Result{}, ErrUnavailable
	}
	if err := connection.Close(); err != nil {
		return Result{}, ErrUnavailable
	}
	closed = true
	groupKind := StableEntryUUID
	if provider.config.Profile == identityprofile.IdentityActiveDirectory {
		groupKind = StableObjectSID
	}
	result := Result{SchemaVersion: SchemaVersion, ProviderID: provider.config.ProviderID,
		ConfigurationVersion: provider.config.ConfigurationVersion, Profile: provider.config.Profile, Plane: provider.config.Plane,
		StableIDKind: provider.config.StableIDKind, StableID: entry.StableID, GroupIDKind: groupKind,
		GroupStableIDs: append([]string(nil), entry.GroupStableIDs...), AuthenticatedAt: request.RequestedAt,
		Strength: webaccess.StrengthAAL1}
	if ValidateResult(result) != nil {
		return Result{}, ErrUnavailable
	}
	return result.DefensiveCopy(), nil
}

func (provider *Provider) secure(state SecurityState) bool {
	if !state.Encrypted || !state.IntegrityProtected || (state.TLSVersion != TLS12 && state.TLSVersion != TLS13) ||
		state.ServerName != provider.config.ServerName || state.TrustReference != provider.config.TrustReference {
		return false
	}
	return true
}

func (provider *Provider) bindSecure(evidence BindEvidence) bool {
	return provider.config.Kind != KindActiveDirectory || evidence.ChannelBindingVerified
}

func (provider *Provider) validEntry(entry Entry) bool {
	if !validDN(entry.DN) || !validStableID(provider.config.StableIDKind, entry.StableID) ||
		len(entry.GroupStableIDs) > int(provider.config.MaximumGroups) || !sort.StringsAreSorted(entry.GroupStableIDs) {
		return false
	}
	groupKind := StableEntryUUID
	if provider.config.Kind == KindActiveDirectory {
		groupKind = StableObjectSID
	}
	for index, value := range entry.GroupStableIDs {
		if !validStableID(groupKind, value) || (index > 0 && entry.GroupStableIDs[index-1] == value) {
			return false
		}
	}
	return true
}
