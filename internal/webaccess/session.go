// Package webaccess defines the provider-neutral browser-session, identity,
// token-custody, gateway, and role contracts selected by ADR 0104. It does not
// implement an identity provider, persistence adapter, or production custody.
package webaccess

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const SchemaVersion = "1.0.0"
const SessionSchemaVersion = "1.1.0"

const (
	MaximumIdleTTL     = 12 * time.Hour
	MaximumAbsoluteTTL = 24 * time.Hour
	MinimumIdleTTL     = time.Minute
	MinimumAbsoluteTTL = 5 * time.Minute
)

var (
	ErrInvalidContract = errors.New("web access: invalid contract")
	ErrUnavailable     = errors.New("web access: required adapter unavailable")
	ErrNotFound        = errors.New("web access: record not found")
	ErrConflict        = errors.New("web access: state conflict")
	ErrUnauthenticated = errors.New("web access: authentication failed")
	ErrForbidden       = errors.New("web access: operation forbidden")
)

func ValidateOrganizationID(value string) error {
	if !organizationPattern.MatchString(value) {
		return ErrInvalidContract
	}
	return nil
}

var (
	organizationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	subjectPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,255}$`)
	tokenPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$`)
	referencePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,511}$`)
)

type DeploymentMode string

const (
	ModeEvaluation DeploymentMode = "evaluation"
	ModeProduction DeploymentMode = "production"
)

type AdapterClass string

const (
	ClassEvaluation AdapterClass = "evaluation-only"
	ClassProduction AdapterClass = "production"
)

type AuthenticationStrength string

const (
	StrengthAAL1 AuthenticationStrength = "AAL1"
	StrengthAAL2 AuthenticationStrength = "AAL2"
	StrengthAAL3 AuthenticationStrength = "AAL3"
)

type SessionState string

const (
	SessionActive  SessionState = "ACTIVE"
	SessionRevoked SessionState = "REVOKED"
	SessionExpired SessionState = "EXPIRED"
)

type SessionPolicy struct {
	IdleTTL     time.Duration
	AbsoluteTTL time.Duration
}

func ValidateSessionPolicy(policy SessionPolicy) error {
	if policy.IdleTTL < MinimumIdleTTL || policy.IdleTTL > MaximumIdleTTL ||
		policy.AbsoluteTTL < MinimumAbsoluteTTL || policy.AbsoluteTTL > MaximumAbsoluteTTL ||
		policy.IdleTTL > policy.AbsoluteTTL {
		return ErrInvalidContract
	}
	return nil
}

// SessionRecord contains safe metadata only. The bearer cookie value and
// identity-provider token bodies are deliberately absent.
type SessionRecord struct {
	SchemaVersion     string
	Key               CorrelationDigest
	CSRF              CorrelationDigest
	OrganizationID    string
	Subject           string
	ProviderID        string
	ProviderSession   *CorrelationDigest
	Roles             []Role
	Strength          AuthenticationStrength
	State             SessionState
	CustodyReference  CustodyReference
	AuthenticatedAt   time.Time
	IssuedAt          time.Time
	LastSeenAt        time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	RevokedAt         *time.Time
	RevocationVersion uint64
	Version           uint64
}

func ValidateSessionRecord(record SessionRecord, policy SessionPolicy) error {
	if ValidateSessionPolicy(policy) != nil || record.SchemaVersion != SessionSchemaVersion ||
		!organizationPattern.MatchString(record.OrganizationID) || !subjectPattern.MatchString(record.Subject) ||
		!tokenPattern.MatchString(record.ProviderID) || ValidateCustodyReference(record.CustodyReference) != nil ||
		record.Key.Purpose != PurposeSession || ValidateCorrelationDigest(record.Key) != nil ||
		record.CSRF.Purpose != PurposeCSRF || ValidateCorrelationDigest(record.CSRF) != nil ||
		!validStrength(record.Strength) || !validSessionState(record.State) || record.Version == 0 || record.RevocationVersion == 0 ||
		len(record.Roles) == 0 || ValidateRoles(record.Roles) != nil {
		return ErrInvalidContract
	}
	for _, value := range []time.Time{record.AuthenticatedAt, record.IssuedAt, record.LastSeenAt, record.IdleExpiresAt, record.AbsoluteExpiresAt} {
		if !canonicalTime(value) {
			return ErrInvalidContract
		}
	}
	if record.AuthenticatedAt.After(record.IssuedAt) || record.IssuedAt.After(record.LastSeenAt) ||
		record.LastSeenAt.After(record.IdleExpiresAt) || record.IdleExpiresAt.After(record.AbsoluteExpiresAt) ||
		record.IdleExpiresAt.Sub(record.LastSeenAt) > policy.IdleTTL || record.AbsoluteExpiresAt.Sub(record.IssuedAt) > policy.AbsoluteTTL {
		return ErrInvalidContract
	}
	if record.State == SessionRevoked {
		if record.RevokedAt == nil || !canonicalTime(*record.RevokedAt) || record.RevokedAt.Before(record.IssuedAt) || record.RevocationVersion == 0 {
			return ErrInvalidContract
		}
	} else if record.RevokedAt != nil {
		return ErrInvalidContract
	}
	if record.ProviderSession != nil && (record.ProviderSession.Purpose != PurposeProviderSession || ValidateCorrelationDigest(*record.ProviderSession) != nil) {
		return ErrInvalidContract
	}
	return nil
}

func (record SessionRecord) DefensiveCopy() SessionRecord {
	copyRecord := record
	copyRecord.Roles = append([]Role(nil), record.Roles...)
	if record.RevokedAt != nil {
		value := *record.RevokedAt
		copyRecord.RevokedAt = &value
	}
	if record.ProviderSession != nil {
		value := *record.ProviderSession
		copyRecord.ProviderSession = &value
	}
	return copyRecord
}

type SessionStore interface {
	Create(context.Context, CreateRequest, SessionPolicy) error
	Load(context.Context, string, CorrelationDigest) (SessionRecord, error)
	Rotate(context.Context, string, CorrelationDigest, RotationRequest, SessionPolicy) error
	Revoke(context.Context, string, CorrelationDigest, RevocationRequest, SessionPolicy) (SessionRecord, error)
}

type CreateRequest struct {
	RequestID string
	Record    SessionRecord
}

func ValidateCreateRequest(request CreateRequest, policy SessionPolicy) error {
	if !tokenPattern.MatchString(request.RequestID) || ValidateSessionRecord(request.Record, policy) != nil || request.Record.State != SessionActive || request.Record.Version != 1 {
		return ErrInvalidContract
	}
	return nil
}

type SessionLocator interface {
	Locate(context.Context, CorrelationDigest) (string, error)
}

type RotationRequest struct {
	RequestID       string
	ExpectedVersion uint64
	RequestedAt     time.Time
	Next            SessionRecord
}

func ValidateRotationRequest(current SessionRecord, request RotationRequest, policy SessionPolicy) error {
	if ValidateSessionRecord(current, policy) != nil || ValidateSessionRecord(request.Next, policy) != nil ||
		!tokenPattern.MatchString(request.RequestID) || request.ExpectedVersion != current.Version || !canonicalTime(request.RequestedAt) ||
		ValidateSessionForUse(current, policy, request.RequestedAt, current.RevocationVersion) != nil || request.Next.OrganizationID != current.OrganizationID ||
		request.Next.Subject != current.Subject || request.Next.ProviderID != current.ProviderID || request.Next.Version != current.Version+1 ||
		request.Next.Key == current.Key || request.Next.CSRF == current.CSRF || request.Next.CustodyReference == current.CustodyReference || request.Next.State != SessionActive || request.Next.IssuedAt.Before(request.RequestedAt) ||
		request.Next.RevocationVersion < current.RevocationVersion || (!rolesEqual(request.Next.Roles, current.Roles) && request.Next.RevocationVersion <= current.RevocationVersion) {
		return ErrInvalidContract
	}
	return nil
}

type RevocationRequest struct {
	RequestID       string
	ExpectedVersion uint64
	Reason          RevocationReason
	RequestedAt     time.Time
}

func ValidateRevocationRequest(current SessionRecord, request RevocationRequest, policy SessionPolicy) error {
	if ValidateSessionRecord(current, policy) != nil || current.State != SessionActive || !tokenPattern.MatchString(request.RequestID) ||
		request.ExpectedVersion != current.Version || ValidateRevocationReason(request.Reason) != nil ||
		!canonicalTime(request.RequestedAt) || request.RequestedAt.Before(current.IssuedAt) {
		return ErrInvalidContract
	}
	return nil
}

type RevocationReason string

const (
	RevocationUserLogout   RevocationReason = "USER_LOGOUT"
	RevocationIDPLogout    RevocationReason = "IDP_LOGOUT"
	RevocationAdmin        RevocationReason = "ADMIN_REVOKED"
	RevocationUserDisabled RevocationReason = "USER_DISABLED"
	RevocationRoleChanged  RevocationReason = "ROLE_CHANGED"
	RevocationSecurity     RevocationReason = "SECURITY_EVENT"
)

func ValidateRevocationReason(reason RevocationReason) error {
	switch reason {
	case RevocationUserLogout, RevocationIDPLogout, RevocationAdmin, RevocationUserDisabled, RevocationRoleChanged, RevocationSecurity:
		return nil
	default:
		return ErrInvalidContract
	}
}

func ValidateSessionForUse(record SessionRecord, policy SessionPolicy, now time.Time, currentRevocationVersion uint64) error {
	if ValidateSessionRecord(record, policy) != nil || !canonicalTime(now) || record.State != SessionActive ||
		now.Before(record.IssuedAt) || !now.Before(record.IdleExpiresAt) || !now.Before(record.AbsoluteExpiresAt) ||
		currentRevocationVersion == 0 || record.RevocationVersion != currentRevocationVersion {
		return ErrUnauthenticated
	}
	return nil
}

type CustodyAuthority struct {
	OrganizationID string
	SessionKey     CorrelationDigest
	ProviderID     string
}

func ValidateCustodyAuthority(authority CustodyAuthority) error {
	if !organizationPattern.MatchString(authority.OrganizationID) || !tokenPattern.MatchString(authority.ProviderID) ||
		authority.SessionKey.Purpose != PurposeSession || ValidateCorrelationDigest(authority.SessionKey) != nil {
		return ErrInvalidContract
	}
	return nil
}

// SensitiveValue deliberately has no exported fields and renders as redacted.
// Reveal is reserved for the exact provider/custody boundary.
type SensitiveValue struct{ value string }

func NewSensitiveValue(value string) (SensitiveValue, error) {
	if len(value) < 1 || len(value) > 16384 || !utf8.ValidString(value) || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n\t ") {
		return SensitiveValue{}, ErrInvalidContract
	}
	return SensitiveValue{value: value}, nil
}

func (value SensitiveValue) Reveal() string { return value.value }
func (SensitiveValue) String() string       { return "[REDACTED]" }
func (SensitiveValue) GoString() string     { return "[REDACTED]" }

type TokenBundle struct {
	AccessToken  SensitiveValue
	RefreshToken SensitiveValue
	TokenType    string
	Scopes       []string
	ExpiresAt    time.Time
}

func ValidateTokenBundle(bundle TokenBundle) error {
	if bundle.AccessToken.value == "" || (bundle.TokenType != "Bearer" && bundle.TokenType != "DPoP") ||
		!canonicalTime(bundle.ExpiresAt) || len(bundle.Scopes) > 128 {
		return ErrInvalidContract
	}
	seen := map[string]struct{}{}
	for _, scope := range bundle.Scopes {
		if !tokenPattern.MatchString(scope) {
			return ErrInvalidContract
		}
		if _, exists := seen[scope]; exists {
			return ErrInvalidContract
		}
		seen[scope] = struct{}{}
	}
	return nil
}

func (bundle TokenBundle) DefensiveCopy() TokenBundle {
	copyBundle := bundle
	copyBundle.Scopes = append([]string(nil), bundle.Scopes...)
	return copyBundle
}

type CustodyReference struct {
	Adapter string
	Value   string
	Version uint64
}

func ValidateCustodyReference(reference CustodyReference) error {
	if !tokenPattern.MatchString(reference.Adapter) || !referencePattern.MatchString(reference.Value) || reference.Version == 0 {
		return ErrInvalidContract
	}
	return nil
}

type TokenCustody interface {
	Descriptor() AdapterDescriptor
	Store(context.Context, CustodyAuthority, TokenBundle) (CustodyReference, error)
	Validate(context.Context, CustodyAuthority, CustodyReference) error
	Load(context.Context, CustodyAuthority, CustodyReference) (TokenBundle, error)
	Delete(context.Context, CustodyAuthority, CustodyReference) error
}

type AdapterDescriptor struct {
	Name  string
	Class AdapterClass
}

func ValidateAdapterDescriptor(descriptor AdapterDescriptor) error {
	if !tokenPattern.MatchString(descriptor.Name) || (descriptor.Class != ClassEvaluation && descriptor.Class != ClassProduction) {
		return ErrInvalidContract
	}
	return nil
}

// SelectTokenCustody performs exact no-fallback adapter selection.
func SelectTokenCustody(name string, mode DeploymentMode, adapters []TokenCustody) (TokenCustody, error) {
	if !tokenPattern.MatchString(name) || (mode != ModeEvaluation && mode != ModeProduction) || len(adapters) == 0 || len(adapters) > 32 {
		return nil, ErrInvalidContract
	}
	var selected TokenCustody
	seen := map[string]struct{}{}
	for _, adapter := range adapters {
		if interfaceIsNil(adapter) {
			return nil, ErrInvalidContract
		}
		descriptor := adapter.Descriptor()
		if ValidateAdapterDescriptor(descriptor) != nil {
			return nil, ErrInvalidContract
		}
		if _, exists := seen[descriptor.Name]; exists {
			return nil, ErrInvalidContract
		}
		seen[descriptor.Name] = struct{}{}
		if descriptor.Name == name {
			selected = adapter
		}
	}
	if selected == nil {
		return nil, ErrUnavailable
	}
	if mode == ModeProduction && selected.Descriptor().Class != ClassProduction {
		return nil, ErrUnavailable
	}
	if mode == ModeProduction {
		bound, ok := selected.(BoundTokenCustody)
		if !ok || ValidateSessionTokenCustodyScope(bound.Scope()) != nil {
			return nil, ErrUnavailable
		}
	}
	return selected, nil
}

func validStrength(value AuthenticationStrength) bool {
	return value == StrengthAAL1 || value == StrengthAAL2 || value == StrengthAAL3
}

func validSessionState(value SessionState) bool {
	return value == SessionActive || value == SessionRevoked || value == SessionExpired
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}

func rolesEqual(left, right []Role) bool {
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
