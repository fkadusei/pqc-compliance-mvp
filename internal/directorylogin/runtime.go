// Package directorylogin binds one server-selected active LDAP provider route
// to governed PQCScan sessions. It owns no listener, provider configuration,
// role database or credential custody implementation.
package directorylogin

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion         = "1.0.0"
	SessionCustodyAdapter = "directory-identity"
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	digestPattern     = regexp.MustCompile(`^sha3-384:[0-9a-f]{96}$`)
)

type RouteResolver interface {
	Resolve(context.Context, string, identityprofile.AccessPlane) (providermanagement.RouteSelection, error)
}

type Authenticator interface {
	Configuration() directory.Configuration
	Authenticate(context.Context, directory.Request) (directory.Result, error)
}

type AuthenticatorResolver interface {
	ResolveDirectoryAuthenticator(context.Context, providermanagement.RouteSelection) (Authenticator, error)
}

// PrincipalRequest contains authenticated stable directory facts only. Login,
// DN, email, display names and raw provider fields are deliberately absent.
type PrincipalRequest struct {
	SchemaVersion       string
	OrganizationID      string
	ProviderID          string
	ProviderVersion     uint64
	ConfigurationDigest string
	BindingVersion      uint64
	Plane               identityprofile.AccessPlane
	StableIDKind        directory.StableIDKind
	StableID            string
	GroupIDKind         directory.StableIDKind
	GroupStableIDs      []string
	AuthenticatedAt     time.Time
}

func (request PrincipalRequest) DefensiveCopy() PrincipalRequest {
	request.GroupStableIDs = append([]string(nil), request.GroupStableIDs...)
	return request
}

func ValidatePrincipalRequest(request PrincipalRequest) error {
	if request.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		!identifierPattern.MatchString(request.ProviderID) || request.ProviderVersion == 0 || request.BindingVersion == 0 ||
		(request.Plane != identityprofile.PlaneAdministration && request.Plane != identityprofile.PlaneUser) ||
		request.StableIDKind != directory.StableEntryUUID || request.GroupIDKind != directory.StableEntryUUID ||
		directory.ValidateStableIdentifier(request.StableIDKind, request.StableID) != nil || len(request.GroupStableIDs) == 0 ||
		len(request.GroupStableIDs) > directory.MaximumGroups || !sort.StringsAreSorted(request.GroupStableIDs) ||
		request.AuthenticatedAt.IsZero() || request.AuthenticatedAt.Location() != time.UTC || request.AuthenticatedAt.Nanosecond() != 0 ||
		!validDigest(request.ConfigurationDigest) {
		return webaccess.ErrInvalidContract
	}
	for index, group := range request.GroupStableIDs {
		if directory.ValidateStableIdentifier(request.GroupIDKind, group) != nil ||
			(index > 0 && request.GroupStableIDs[index-1] == group) {
			return webaccess.ErrInvalidContract
		}
	}
	return nil
}

type SessionRequest struct {
	SchemaVersion string
	Route         providermanagement.RouteSelection
	Subject       string
}

func ValidateSessionRequest(request SessionRequest) error {
	if request.SchemaVersion != SchemaVersion || providermanagement.ValidateRouteSelection(request.Route) != nil ||
		request.Route.Source != providermanagement.RouteExternalCandidate || request.Route.IdentityProfile != identityprofile.IdentityLDAP ||
		directory.ValidateStableIdentifier(directory.StableEntryUUID, request.Subject) != nil {
		return webaccess.ErrInvalidContract
	}
	return nil
}

// GovernanceResolver owns organization membership, stable group-to-role
// mappings and current-session revocation authority. Provider responses do not.
type GovernanceResolver interface {
	ResolveDirectoryPrincipal(context.Context, PrincipalRequest) (webaccess.GovernedPrincipal, error)
	ResolveDirectorySession(context.Context, SessionRequest) (webaccess.GovernedPrincipal, error)
}

type LoginRequest struct {
	SchemaVersion string
	RequestID     string
	ExpectedRoute providermanagement.RouteSelection
	Login         string
	Password      *directory.Password
	SourceDigest  string
}

type LoginResult struct {
	Session webaccess.OpaqueValue
	CSRF    webaccess.OpaqueValue
	Record  webaccess.SessionRecord
}

type Runtime struct {
	organizationID string
	plane          identityprofile.AccessPlane
	routes         RouteResolver
	authenticators AuthenticatorResolver
	governance     GovernanceResolver
	sessions       webaccess.SessionStore
	policy         webaccess.SessionPolicy
	now            func() time.Time
}

func New(organizationID string, plane identityprofile.AccessPlane, routes RouteResolver,
	authenticators AuthenticatorResolver, governance GovernanceResolver, sessions webaccess.SessionStore,
	policy webaccess.SessionPolicy, now func() time.Time) (*Runtime, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) || routes == nil ||
		authenticators == nil || governance == nil || sessions == nil || webaccess.ValidateSessionPolicy(policy) != nil || now == nil {
		return nil, webaccess.ErrInvalidContract
	}
	return &Runtime{organizationID: organizationID, plane: plane, routes: routes, authenticators: authenticators,
		governance: governance, sessions: sessions, policy: policy, now: now}, nil
}

func (runtime *Runtime) OrganizationID() string {
	if runtime == nil {
		return ""
	}
	return runtime.organizationID
}

func (runtime *Runtime) Plane() identityprofile.AccessPlane {
	if runtime == nil {
		return ""
	}
	return runtime.plane
}

func (runtime *Runtime) ActiveRoute(ctx context.Context) (providermanagement.RouteSelection, error) {
	if runtime == nil || ctx == nil || ctx.Err() != nil {
		return providermanagement.RouteSelection{}, webaccess.ErrUnavailable
	}
	route, err := runtime.routes.Resolve(ctx, runtime.organizationID, runtime.plane)
	if err != nil || providermanagement.ValidateRouteSelection(route) != nil || route.OrganizationID != runtime.organizationID ||
		route.Plane != runtime.plane || route.Source != providermanagement.RouteExternalCandidate ||
		route.IdentityProfile != identityprofile.IdentityLDAP || route.Configuration == nil {
		return providermanagement.RouteSelection{}, webaccess.ErrUnavailable
	}
	return route.DefensiveCopy(), nil
}

func (runtime *Runtime) Authenticate(ctx context.Context, request LoginRequest) (LoginResult, error) {
	if request.Password != nil {
		defer request.Password.Destroy()
	}
	if runtime == nil || ctx == nil || ctx.Err() != nil || request.SchemaVersion != SchemaVersion ||
		!identifierPattern.MatchString(request.RequestID) || request.Password == nil ||
		providermanagement.ValidateRouteSelection(request.ExpectedRoute) != nil {
		return LoginResult{}, webaccess.ErrUnauthenticated
	}
	at := runtime.now().UTC().Truncate(time.Second)
	directoryRequest := directory.Request{SchemaVersion: directory.SchemaVersion, RequestID: request.RequestID,
		Login: request.Login, Password: request.Password, SourceDigest: request.SourceDigest, RequestedAt: at}
	if directory.ValidateRequest(directoryRequest) != nil {
		return LoginResult{}, webaccess.ErrUnauthenticated
	}
	route, err := runtime.ActiveRoute(ctx)
	if err != nil {
		return LoginResult{}, webaccess.ErrUnavailable
	}
	if !reflect.DeepEqual(route, request.ExpectedRoute) {
		return LoginResult{}, webaccess.ErrUnauthenticated
	}
	want, err := providermanagement.DirectoryProviderConfigurationForRoute(route)
	if err != nil {
		return LoginResult{}, webaccess.ErrUnavailable
	}
	authenticator, err := runtime.authenticators.ResolveDirectoryAuthenticator(ctx, route.DefensiveCopy())
	if err != nil || authenticator == nil || !reflect.DeepEqual(authenticator.Configuration(), want) {
		return LoginResult{}, webaccess.ErrUnavailable
	}
	identity, err := authenticator.Authenticate(ctx, directoryRequest)
	if errors.Is(err, directory.ErrUnauthenticated) {
		return LoginResult{}, webaccess.ErrUnauthenticated
	}
	if err != nil || directory.ValidateResult(identity) != nil || identity.ProviderID != route.ProviderID ||
		identity.ConfigurationVersion != route.ProviderVersion || identity.Profile != identityprofile.IdentityLDAP ||
		identity.Plane != runtime.plane || identity.StableIDKind != directory.StableEntryUUID ||
		identity.GroupIDKind != directory.StableEntryUUID || identity.Strength != webaccess.StrengthAAL1 ||
		identity.AuthenticatedAt != at || !contains(identity.GroupStableIDs, route.Configuration.ExternalGroupID) {
		return LoginResult{}, webaccess.ErrUnauthenticated
	}
	principalRequest := PrincipalRequest{SchemaVersion: SchemaVersion, OrganizationID: runtime.organizationID,
		ProviderID: route.ProviderID, ProviderVersion: route.ProviderVersion, ConfigurationDigest: route.ConfigurationDigest,
		BindingVersion: route.BindingVersion, Plane: runtime.plane, StableIDKind: identity.StableIDKind,
		StableID: identity.StableID, GroupIDKind: identity.GroupIDKind, GroupStableIDs: append([]string(nil), identity.GroupStableIDs...),
		AuthenticatedAt: identity.AuthenticatedAt}
	principal, err := runtime.governance.ResolveDirectoryPrincipal(ctx, principalRequest.DefensiveCopy())
	if errors.Is(err, webaccess.ErrUnavailable) {
		return LoginResult{}, webaccess.ErrUnavailable
	}
	if err != nil {
		return LoginResult{}, webaccess.ErrUnauthenticated
	}
	if !validPrincipalForPlane(principal, runtime.organizationID, runtime.plane, identity.StableID) {
		return LoginResult{}, webaccess.ErrUnavailable
	}
	session, sessionDigest, sessionErr := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfDigest, csrfErr := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if sessionErr != nil || csrfErr != nil {
		return LoginResult{}, webaccess.ErrUnavailable
	}
	custody := routeCustody(route)
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: sessionDigest, CSRF: csrfDigest,
		OrganizationID: runtime.organizationID, Subject: principal.Subject, ProviderID: route.ProviderID,
		Roles: append([]webaccess.Role(nil), principal.Roles...), Strength: webaccess.StrengthAAL1, State: webaccess.SessionActive,
		CustodyReference: custody, AuthenticatedAt: identity.AuthenticatedAt, IssuedAt: at, LastSeenAt: at,
		IdleExpiresAt: at.Add(runtime.policy.IdleTTL), AbsoluteExpiresAt: at.Add(runtime.policy.AbsoluteTTL),
		RevocationVersion: principal.RevocationVersion, Version: 1}
	if webaccess.ValidateSessionRecord(record, runtime.policy) != nil ||
		runtime.sessions.Create(ctx, webaccess.CreateRequest{RequestID: "directory-session-" + sessionDigest.Value[:32], Record: record}, runtime.policy) != nil {
		return LoginResult{}, webaccess.ErrUnavailable
	}
	return LoginResult{Session: session, CSRF: csrf, Record: record.DefensiveCopy()}, nil
}

func (runtime *Runtime) AuthenticateSession(ctx context.Context, session webaccess.OpaqueValue) (webaccess.SessionRecord, webaccess.GovernedPrincipal, error) {
	if runtime == nil || ctx == nil || ctx.Err() != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	key, err := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	if err != nil {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	record, err := runtime.sessions.Load(ctx, runtime.organizationID, key)
	at := runtime.now().UTC().Truncate(time.Second)
	if err != nil || webaccess.ValidateSessionForUse(record, runtime.policy, at, record.RevocationVersion) != nil ||
		record.OrganizationID != runtime.organizationID || record.Strength != webaccess.StrengthAAL1 ||
		record.CustodyReference.Adapter != SessionCustodyAdapter || !validStoredRolesForPlane(record.Roles, runtime.plane) {
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	route, routeErr := runtime.ActiveRoute(ctx)
	if routeErr != nil || record.ProviderID != route.ProviderID || record.CustodyReference != routeCustody(route) {
		runtime.revoke(ctx, record, at)
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	request := SessionRequest{SchemaVersion: SchemaVersion, Route: route.DefensiveCopy(), Subject: record.Subject}
	principal, err := runtime.governance.ResolveDirectorySession(ctx, request)
	if err != nil || !validPrincipalForPlane(principal, runtime.organizationID, runtime.plane, record.Subject) ||
		principal.RevocationVersion != record.RevocationVersion || !rolesEqual(principal.Roles, record.Roles) {
		runtime.revoke(ctx, record, at)
		return webaccess.SessionRecord{}, webaccess.GovernedPrincipal{}, webaccess.ErrUnauthenticated
	}
	return record.DefensiveCopy(), principalCopy(principal), nil
}

func (runtime *Runtime) Logout(ctx context.Context, session webaccess.OpaqueValue) error {
	if runtime == nil || ctx == nil || ctx.Err() != nil {
		return webaccess.ErrUnauthenticated
	}
	record, _, err := runtime.AuthenticateSession(ctx, session)
	if err != nil {
		return webaccess.ErrUnauthenticated
	}
	_, err = runtime.sessions.Revoke(ctx, runtime.organizationID, record.Key, webaccess.RevocationRequest{
		RequestID: "directory-logout-" + record.Key.Value[:32], ExpectedVersion: record.Version,
		Reason: webaccess.RevocationUserLogout, RequestedAt: runtime.now().UTC().Truncate(time.Second)}, runtime.policy)
	if err != nil {
		return webaccess.ErrUnavailable
	}
	return nil
}

func (runtime *Runtime) revoke(ctx context.Context, record webaccess.SessionRecord, at time.Time) {
	if webaccess.ValidateSessionRecord(record, runtime.policy) != nil || record.State != webaccess.SessionActive {
		return
	}
	_, _ = runtime.sessions.Revoke(context.WithoutCancel(ctx), runtime.organizationID, record.Key, webaccess.RevocationRequest{
		RequestID: "directory-authority-" + record.Key.Value[:32], ExpectedVersion: record.Version,
		Reason: webaccess.RevocationSecurity, RequestedAt: at}, runtime.policy)
}

func routeCustody(route providermanagement.RouteSelection) webaccess.CustodyReference {
	return webaccess.CustodyReference{Adapter: SessionCustodyAdapter,
		Value:   fmt.Sprintf("provider:%s:v%d:binding:%d", route.ProviderID, route.ProviderVersion, route.BindingVersion),
		Version: route.ProviderVersion}
}

func validPrincipalForPlane(principal webaccess.GovernedPrincipal, organizationID string,
	plane identityprofile.AccessPlane, subject string) bool {
	return webaccess.ValidateGovernedPrincipal(principal) == nil && principal.OrganizationID == organizationID &&
		principal.Subject == subject && validStoredRolesForPlane(principal.Roles, plane)
}

func validStoredRolesForPlane(roles []webaccess.Role, plane identityprofile.AccessPlane) bool {
	if webaccess.ValidateRoles(roles) != nil {
		return false
	}
	if plane == identityprofile.PlaneAdministration {
		return len(roles) == 1 && roles[0] == webaccess.RoleOrganizationAdministrator
	}
	if plane != identityprofile.PlaneUser {
		return false
	}
	for _, role := range roles {
		if role == webaccess.RoleOrganizationAdministrator || role == webaccess.RolePlatformOperator {
			return false
		}
	}
	return true
}

func contains(sorted []string, value string) bool {
	index := sort.SearchStrings(sorted, value)
	return index < len(sorted) && sorted[index] == value
}

func rolesEqual(left, right []webaccess.Role) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func principalCopy(principal webaccess.GovernedPrincipal) webaccess.GovernedPrincipal {
	principal.Roles = append([]webaccess.Role(nil), principal.Roles...)
	return principal
}

func validDigest(value string) bool {
	return len(value) == len("sha3-384:")+96 && digestPattern.MatchString(value)
}
