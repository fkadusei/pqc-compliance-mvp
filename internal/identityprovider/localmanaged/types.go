// Package localmanaged implements the production-managed local password
// foundation. It is intentionally separate from the evaluation-only
// localpassword adapter and does not expose browser, persistence, bootstrap,
// recovery, or account-management authority.
package localmanaged

import (
	"context"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	AdapterName             = "local-managed"
	SchemaVersion           = "1.0.0"
	VerifierProfileVersion  = "argon2id-rfc9106-production-v1"
	PasswordPolicyVersion   = "nist-sp800-63b-4-single-factor-v1"
	BlocklistProfileVersion = "normalized-exact-blocklist-v1"

	MinimumPasswordRunes = 15
	MaximumPasswordRunes = 128
	MaximumPasswordBytes = 1024

	VerifierMemoryKiB   uint32 = 64 * 1024
	VerifierIterations  uint32 = 3
	VerifierParallelism uint8  = 4
	VerifierSaltBytes          = 16
	VerifierKeyBytes    uint32 = 32

	MaximumConcurrentVerifications = 4
	MaximumBlocklistEntries        = 1_000_000
	MaximumBlocklistBytes          = 64 << 20
	RecoveryTTL                    = 30 * time.Minute
)

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

var (
	accountIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	usernamePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{2,63}$`)
	sourceDigestPattern = regexp.MustCompile(`^[0-9a-f]{96}$`)
)

var (
	ErrInvalidContract = errors.New("production local identity: invalid contract")
	ErrUnavailable     = errors.New("production local identity: unavailable")
	ErrPasswordBlocked = errors.New("production local identity: password is blocked")
	ErrPasswordReused  = errors.New("production local identity: password was already in use")
)

// Password owns a caller-supplied password copy so that it can be explicitly
// destroyed. Formatting never exposes the body.
type Password struct{ value []byte }

func NewPassword(value []byte) (*Password, error) {
	if len(value) == 0 || len(value) > MaximumPasswordBytes || !utf8.Valid(value) {
		return nil, ErrInvalidContract
	}
	return &Password{value: append([]byte(nil), value...)}, nil
}

func (password *Password) bytes() []byte {
	if password == nil {
		return nil
	}
	return password.value
}

func (password *Password) Destroy() {
	if password == nil {
		return
	}
	zero(password.value)
	password.value = nil
}

func PasswordsEqual(left, right *Password) bool {
	if left == nil || right == nil || len(left.bytes()) != len(right.bytes()) {
		return false
	}
	return subtle.ConstantTimeCompare(left.bytes(), right.bytes()) == 1
}

func (*Password) String() string   { return "[REDACTED]" }
func (*Password) GoString() string { return "[REDACTED]" }

type BlocklistDescriptor struct {
	SchemaVersion  string `json:"schema_version"`
	ProfileVersion string `json:"profile_version"`
	Adapter        string `json:"adapter"`
	Version        string `json:"version"`
	ContentDigest  string `json:"content_digest"`
	EntryCount     int    `json:"entry_count"`
}

func validateBlocklistDescriptor(descriptor BlocklistDescriptor) error {
	algorithm, _, digestErr := contentdigest.Parse(descriptor.ContentDigest)
	if descriptor.SchemaVersion != SchemaVersion || descriptor.ProfileVersion != BlocklistProfileVersion || !identifierPattern.MatchString(descriptor.Adapter) ||
		!identifierPattern.MatchString(descriptor.Version) || descriptor.EntryCount < 1 ||
		descriptor.EntryCount > MaximumBlocklistEntries || digestErr != nil || algorithm != contentdigest.SHA3_384 {
		return ErrInvalidContract
	}
	return nil
}

func ValidateBlocklistDescriptor(descriptor BlocklistDescriptor) error {
	return validateBlocklistDescriptor(descriptor)
}

// VerifierRecord is algorithm-labelled and binds password issuance to the
// exact password policy and immutable blocklist snapshot that screened it.
// Salt and digest are verifier material and must not be logged.
type VerifierRecord struct {
	SchemaVersion           string
	ProfileVersion          string
	PasswordPolicyVersion   string
	BlocklistProfileVersion string
	BlocklistVersion        string
	BlocklistContentDigest  string
	Salt                    []byte
	Digest                  []byte
	MemoryKiB               uint32
	Iterations              uint32
	Parallelism             uint8
	KeyBytes                uint32
}

func ValidateVerifierRecord(record VerifierRecord) error {
	algorithm, _, digestErr := contentdigest.Parse(record.BlocklistContentDigest)
	if record.SchemaVersion != SchemaVersion || record.ProfileVersion != VerifierProfileVersion ||
		record.PasswordPolicyVersion != PasswordPolicyVersion || record.BlocklistProfileVersion != BlocklistProfileVersion || !identifierPattern.MatchString(record.BlocklistVersion) ||
		digestErr != nil || algorithm != contentdigest.SHA3_384 || len(record.Salt) != VerifierSaltBytes ||
		len(record.Digest) != int(VerifierKeyBytes) || record.MemoryKiB != VerifierMemoryKiB ||
		record.Iterations != VerifierIterations || record.Parallelism != VerifierParallelism ||
		record.KeyBytes != VerifierKeyBytes {
		return ErrInvalidContract
	}
	return nil
}

func (record VerifierRecord) DefensiveCopy() VerifierRecord {
	record.Salt = append([]byte(nil), record.Salt...)
	record.Digest = append([]byte(nil), record.Digest...)
	return record
}

func (VerifierRecord) String() string   { return "[REDACTED PASSWORD VERIFIER]" }
func (VerifierRecord) GoString() string { return "[REDACTED PASSWORD VERIFIER]" }

func validateUsername(username string) error {
	if !identifierPattern.MatchString(username) {
		return fmt.Errorf("%w: username", ErrInvalidContract)
	}
	return nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

type AccountState string

const (
	AccountStaged          AccountState = "STAGED"
	AccountActive          AccountState = "ACTIVE"
	AccountDisabled        AccountState = "DISABLED"
	AccountRecoveryPending AccountState = "RECOVERY_PENDING"
	AccountRemoved         AccountState = "REMOVED"
)

type Principal struct {
	OrganizationID     string
	AccountID          string
	Username           string
	ApplicationSubject string
	Roles              []webaccess.Role
	RevocationVersion  uint64
	CredentialVersion  uint64
	LifecycleVersion   uint64
	State              AccountState
}

func ValidatePrincipal(principal Principal) error {
	if webaccess.ValidateOrganizationID(principal.OrganizationID) != nil || !accountIDPattern.MatchString(principal.AccountID) ||
		!usernamePattern.MatchString(principal.Username) || webaccess.ValidateRoles(principal.Roles) != nil ||
		!sort.SliceIsSorted(principal.Roles, func(i, j int) bool { return principal.Roles[i] < principal.Roles[j] }) ||
		principal.RevocationVersion == 0 || principal.CredentialVersion == 0 || principal.LifecycleVersion == 0 ||
		(principal.State != AccountStaged && principal.State != AccountActive && principal.State != AccountDisabled && principal.State != AccountRecoveryPending && principal.State != AccountRemoved) {
		return ErrInvalidContract
	}
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: principal.OrganizationID,
		Subject: principal.ApplicationSubject, Roles: append([]webaccess.Role(nil), principal.Roles...), RevocationVersion: principal.RevocationVersion})
}

func (principal Principal) DefensiveCopy() Principal {
	principal.Roles = append([]webaccess.Role(nil), principal.Roles...)
	return principal
}

type StageAccountRequest struct {
	SchemaVersion      string
	OrganizationID     string
	AccountID          string
	Username           string
	ApplicationSubject string
	Roles              []webaccess.Role
	Password           *Password
	RequestedAt        time.Time
}

func ValidateStageAccountRequest(request StageAccountRequest) error {
	if request.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		!accountIDPattern.MatchString(request.AccountID) || !usernamePattern.MatchString(request.Username) || request.Password == nil ||
		webaccess.ValidateRoles(request.Roles) != nil || !sort.SliceIsSorted(request.Roles, func(i, j int) bool { return request.Roles[i] < request.Roles[j] }) ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return ErrInvalidContract
	}
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID,
		Subject: request.ApplicationSubject, Roles: append([]webaccess.Role(nil), request.Roles...), RevocationVersion: 1})
}

type AuthenticationRequest struct {
	SchemaVersion  string
	OrganizationID string
	Username       string
	Password       *Password
	SourceDigest   string
	RequestedAt    time.Time
}

type AuthenticationResult struct {
	Principal        webaccess.GovernedPrincipal
	ProviderID       string
	CustodyReference webaccess.CustodyReference
	AuthenticatedAt  time.Time
	Strength         webaccess.AuthenticationStrength
}

// StagedAuthenticationRequest proves a staged credential under the production
// verifier and throttle boundary without creating a login session or custody
// reference. It is usable only by the future private bootstrap composition.
type StagedAuthenticationRequest struct {
	SchemaVersion             string
	OrganizationID            string
	AccountID                 string
	Username                  string
	Password                  *Password `json:"-"`
	SourceDigest              string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	ExpectedRevocationVersion uint64
	RequestedAt               time.Time
}

func ValidateStagedAuthenticationRequest(request StagedAuthenticationRequest) error {
	if request.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		!accountIDPattern.MatchString(request.AccountID) || !usernamePattern.MatchString(request.Username) || request.Password == nil ||
		ValidateSourceDigest(request.SourceDigest) != nil || request.ExpectedCredentialVersion == 0 ||
		request.ExpectedLifecycleVersion == 0 || request.ExpectedRevocationVersion == 0 || request.RequestedAt.IsZero() ||
		request.RequestedAt.Location() != time.UTC {
		return ErrInvalidContract
	}
	return nil
}

type StagedAuthenticationResult struct {
	Principal       Principal
	ProviderID      string
	AuthenticatedAt time.Time
	Strength        webaccess.AuthenticationStrength
}

type Store interface {
	StageManagedAccount(context.Context, StageAccountRequest, VerifierRecord) (Principal, error)
	AuthenticateManagedAccount(context.Context, AuthenticationRequest, VerifierRecord, func(context.Context, VerifierRecord) (bool, error)) (Principal, error)
	ProveStagedManagedAccount(context.Context, StagedAuthenticationRequest, VerifierRecord, func(context.Context, VerifierRecord) (bool, error)) (Principal, error)
	ResolveManagedSession(context.Context, string, string) (webaccess.GovernedPrincipal, error)
	ValidateManagedSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error
	ApplyManagedLifecycle(context.Context, LifecycleRequest) (LifecycleResult, error)
	ChangeManagedPassword(context.Context, PasswordChangeRequest, VerifierRecord, VerifierRecord,
		func(context.Context, VerifierRecord) (bool, error), func(context.Context, VerifierRecord) (bool, error)) (LifecycleResult, error)
	LookupManagedPasswordChange(context.Context, PasswordChangeRequest) (LifecycleResult, bool, error)
	BeginManagedRecovery(context.Context, RecoveryProvisionRequest) (LifecycleResult, error)
	CompleteManagedRecovery(context.Context, RecoveryCompletionRequest, VerifierRecord,
		func(context.Context, VerifierRecord) (bool, error)) (LifecycleResult, error)
	LookupManagedRecoveryCompletion(context.Context, RecoveryCompletionRequest) (LifecycleResult, bool, error)
	ManagedRecoveryStatus(context.Context, RecoveryStatusRequest) (RecoveryActivationStatus, error)
	CancelManagedRecovery(context.Context, RecoveryCancellationRequest) error
}

type RecoveryActivationStatus string

const (
	RecoveryNotActive RecoveryActivationStatus = "NOT_ACTIVE"
	RecoveryExact     RecoveryActivationStatus = "EXACT"
	RecoveryConflict  RecoveryActivationStatus = "CONFLICT"
)

type RecoveryStatusRequest struct{ OrganizationID, RequestID, AccountID, CapabilityDigest string }
type RecoveryCancellationRequest struct {
	RecoveryStatusRequest
	RequestedAt time.Time
}

type LifecycleAction string

const (
	LifecycleDisable LifecycleAction = "DISABLE"
	LifecycleRemove  LifecycleAction = "REMOVE"
)

type LifecycleRequest struct {
	SchemaVersion                  string
	RequestID                      string
	OrganizationID                 string
	ActorAccountID                 string
	ActorSubject                   string
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
	Action                         LifecycleAction
	RequestedAt                    time.Time
}

func ValidateLifecycleRequest(request LifecycleRequest) error {
	if request.SchemaVersion != SchemaVersion || !accountIDPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || !accountIDPattern.MatchString(request.ActorAccountID) ||
		!accountIDPattern.MatchString(request.TargetAccountID) || request.ActorAccountID == request.TargetAccountID ||
		request.ExpectedActorCredentialVersion == 0 || request.ExpectedActorLifecycleVersion == 0 ||
		request.ExpectedActorRevocationVersion == 0 || request.ExpectedTargetLifecycleVersion == 0 ||
		(request.Action != LifecycleDisable && request.Action != LifecycleRemove) || request.RequestedAt.IsZero() ||
		request.RequestedAt.Location() != time.UTC {
		return ErrInvalidContract
	}
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID,
		Subject: request.ActorSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
		RevocationVersion: request.ExpectedActorRevocationVersion})
}

type LifecycleResult struct {
	Principal Principal
	Replayed  bool
}

type PasswordChangeRequest struct {
	SchemaVersion             string
	RequestID                 string
	OrganizationID            string
	AccountID                 string
	Username                  string
	ApplicationSubject        string
	IntentDigest              webaccess.CorrelationDigest
	SourceDigest              string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	ExpectedRevocationVersion uint64
	CurrentPassword           *Password `json:"-"`
	NewPassword               *Password `json:"-"`
	RequestedAt               time.Time
}

func ValidatePasswordChangeRequest(request PasswordChangeRequest) error {
	if request.SchemaVersion != SchemaVersion || !accountIDPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || !accountIDPattern.MatchString(request.AccountID) || !usernamePattern.MatchString(request.Username) ||
		request.ExpectedCredentialVersion == 0 || request.ExpectedLifecycleVersion == 0 || request.ExpectedRevocationVersion == 0 ||
		request.CurrentPassword == nil || request.NewPassword == nil || ValidateSourceDigest(request.SourceDigest) != nil ||
		request.IntentDigest.Purpose != webaccess.PurposeLocalForm || webaccess.ValidateCorrelationDigest(request.IntentDigest) != nil ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return ErrInvalidContract
	}
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID,
		Subject: request.ApplicationSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
		RevocationVersion: request.ExpectedRevocationVersion})
}

type RecoveryProvisionRequest struct {
	SchemaVersion                  string
	RequestID                      string
	OrganizationID                 string
	ActorAccountID                 string
	ActorSubject                   string
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
	RecoveryDigest                 webaccess.CorrelationDigest
	RecoveryExpiresAt              time.Time
	RequestedAt                    time.Time
}

func ValidateRecoveryProvisionRequest(request RecoveryProvisionRequest) error {
	if request.SchemaVersion != SchemaVersion || !accountIDPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || !accountIDPattern.MatchString(request.ActorAccountID) ||
		!accountIDPattern.MatchString(request.TargetAccountID) || request.ActorAccountID == request.TargetAccountID ||
		request.ExpectedActorCredentialVersion == 0 || request.ExpectedActorLifecycleVersion == 0 ||
		request.ExpectedActorRevocationVersion == 0 || request.ExpectedTargetLifecycleVersion == 0 ||
		request.RecoveryDigest.Purpose != webaccess.PurposeLocalRecovery || webaccess.ValidateCorrelationDigest(request.RecoveryDigest) != nil ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC || request.RecoveryExpiresAt.IsZero() ||
		request.RecoveryExpiresAt.Location() != time.UTC || !request.RecoveryExpiresAt.After(request.RequestedAt) ||
		request.RecoveryExpiresAt.Sub(request.RequestedAt) > RecoveryTTL {
		return ErrInvalidContract
	}
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID,
		Subject: request.ActorSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
		RevocationVersion: request.ExpectedActorRevocationVersion})
}

type RecoveryCompletionRequest struct {
	SchemaVersion             string
	RequestID                 string
	OrganizationID            string
	AccountID                 string
	Username                  string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	ExpectedRevocationVersion uint64
	Recovery                  webaccess.OpaqueValue `json:"-"`
	NewPassword               *Password             `json:"-"`
	RequestedAt               time.Time
}

func ValidateRecoveryCompletionRequest(request RecoveryCompletionRequest) error {
	if request.SchemaVersion != SchemaVersion || !accountIDPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || !accountIDPattern.MatchString(request.AccountID) ||
		!usernamePattern.MatchString(request.Username) || request.ExpectedCredentialVersion == 0 ||
		request.ExpectedLifecycleVersion == 0 || request.ExpectedRevocationVersion == 0 || request.Recovery.Reveal() == "" ||
		request.NewPassword == nil || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return ErrInvalidContract
	}
	return nil
}

func NormalizeUsername(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if !usernamePattern.MatchString(value) {
		return "", ErrInvalidContract
	}
	return value, nil
}

func DigestLoginSource(address netip.Addr) (string, error) {
	if !address.IsValid() {
		return "", ErrInvalidContract
	}
	hash := sha3.New384()
	_, _ = hash.Write([]byte("pqcscan:production-local-password:login-source:v1\x00"))
	_, _ = hash.Write([]byte(address.Unmap().String()))
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func ValidateSourceDigest(value string) error {
	if !sourceDigestPattern.MatchString(value) {
		return ErrInvalidContract
	}
	return nil
}

func ValidateAccountID(value string) error {
	if !accountIDPattern.MatchString(value) {
		return ErrInvalidContract
	}
	return nil
}
