// Package localpassword implements the evaluation-only local administrator
// identity foundation selected by ADR 0113. It is unavailable to production
// mode and contains no browser HTTP handler.
package localpassword

import (
	"context"
	"crypto/sha3"
	"encoding/hex"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/webaccess"
)

const (
	AdapterName            = "local-password-evaluation"
	VerifierProfileVersion = "argon2id-rfc9106-evaluation-v1"
	SchemaVersion          = "1.0.0"
	MinimumPasswordRunes   = 15
	MaximumPasswordRunes   = 128
	MaximumPasswordBytes   = 1024
	ActivationTTL          = 30 * time.Minute
)

const (
	VerifierMemoryKiB   uint32 = 19 * 1024
	VerifierIterations  uint32 = 2
	VerifierParallelism uint8  = 1
	VerifierSaltBytes          = 16
	VerifierKeyBytes    uint32 = 32
)

type AccountState string

const (
	AccountPendingActivation AccountState = "PENDING_ACTIVATION"
	AccountActive            AccountState = "ACTIVE"
	AccountDisabled          AccountState = "DISABLED"
	AccountRecoveryPending   AccountState = "RECOVERY_PENDING"
	AccountRemoved           AccountState = "REMOVED"
)

var (
	accountIDPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	usernamePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$`)
	sourceDigestPattern = regexp.MustCompile(`^[0-9a-f]{96}$`)
)

type Password struct{ value []byte }

func NewPassword(value []byte) (*Password, error) {
	if len(value) < 1 || len(value) > MaximumPasswordBytes || !utf8.Valid(value) {
		return nil, webaccess.ErrInvalidContract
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
	for index := range password.value {
		password.value[index] = 0
	}
	password.value = nil
}

func (*Password) String() string   { return "[REDACTED]" }
func (*Password) GoString() string { return "[REDACTED]" }

type VerifierRecord struct {
	ProfileVersion string
	Salt           []byte
	Digest         []byte
	MemoryKiB      uint32
	Iterations     uint32
	Parallelism    uint8
	KeyBytes       uint32
}

func ValidateVerifierRecord(record VerifierRecord) error {
	if record.ProfileVersion != VerifierProfileVersion || len(record.Salt) != VerifierSaltBytes || len(record.Digest) != int(VerifierKeyBytes) ||
		record.MemoryKiB != VerifierMemoryKiB || record.Iterations != VerifierIterations || record.Parallelism != VerifierParallelism || record.KeyBytes != VerifierKeyBytes {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func (record VerifierRecord) DefensiveCopy() VerifierRecord {
	record.Salt = append([]byte(nil), record.Salt...)
	record.Digest = append([]byte(nil), record.Digest...)
	return record
}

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
	if !accountIDPattern.MatchString(principal.AccountID) || !usernamePattern.MatchString(principal.Username) ||
		strings.ToLower(principal.Username) != principal.Username || principal.CredentialVersion > 1<<62 || principal.RevocationVersion == 0 ||
		principal.LifecycleVersion == 0 ||
		(principal.State != AccountPendingActivation && principal.State != AccountActive && principal.State != AccountDisabled &&
			principal.State != AccountRecoveryPending && principal.State != AccountRemoved) ||
		webaccess.ValidateRoles(principal.Roles) != nil {
		return webaccess.ErrInvalidContract
	}
	governed := webaccess.GovernedPrincipal{OrganizationID: principal.OrganizationID, Subject: principal.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), principal.Roles...), RevocationVersion: principal.RevocationVersion}
	if webaccess.ValidateGovernedPrincipal(governed) != nil {
		return webaccess.ErrInvalidContract
	}
	if principal.State == AccountPendingActivation && principal.CredentialVersion != 0 {
		return webaccess.ErrInvalidContract
	}
	if (principal.State == AccountActive || principal.State == AccountDisabled || principal.State == AccountRecoveryPending || principal.State == AccountRemoved) && principal.CredentialVersion == 0 {
		return webaccess.ErrInvalidContract
	}
	if principal.State == AccountDisabled && principal.CredentialVersion == 0 {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func (principal Principal) DefensiveCopy() Principal {
	principal.Roles = append([]webaccess.Role(nil), principal.Roles...)
	return principal
}

type ProvisionRequest struct {
	SchemaVersion       string
	OrganizationID      string
	AccountID           string
	Username            string
	ApplicationSubject  string
	Roles               []webaccess.Role
	ActivationDigest    webaccess.CorrelationDigest
	RequestedAt         time.Time
	ActivationExpiresAt time.Time
}

func ValidateProvisionRequest(request ProvisionRequest) error {
	if request.SchemaVersion != SchemaVersion || !accountIDPattern.MatchString(request.AccountID) || !usernamePattern.MatchString(request.Username) ||
		strings.ToLower(request.Username) != request.Username || !sort.SliceIsSorted(request.Roles, func(i, j int) bool { return request.Roles[i] < request.Roles[j] }) ||
		webaccess.ValidateRoles(request.Roles) != nil || request.ActivationDigest.Purpose != webaccess.PurposeLocalActivation ||
		webaccess.ValidateCorrelationDigest(request.ActivationDigest) != nil || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC ||
		request.ActivationExpiresAt.IsZero() || request.ActivationExpiresAt.Location() != time.UTC ||
		!request.ActivationExpiresAt.After(request.RequestedAt) || request.ActivationExpiresAt.Sub(request.RequestedAt) > ActivationTTL {
		return webaccess.ErrInvalidContract
	}
	governed := webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID, Subject: request.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), request.Roles...), RevocationVersion: 1}
	return webaccess.ValidateGovernedPrincipal(governed)
}

type ActivationRequest struct {
	SchemaVersion  string
	OrganizationID string
	Username       string
	Activation     webaccess.OpaqueValue
	NewPassword    *Password
	RequestedAt    time.Time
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

type RecoveryProvisionRequest struct {
	SchemaVersion            string
	OrganizationID           string
	AccountID                string
	ExpectedLifecycleVersion uint64
	RecoveryDigest           webaccess.CorrelationDigest
	RequestedAt              time.Time
	RecoveryExpiresAt        time.Time
}

func ValidateRecoveryProvisionRequest(request RecoveryProvisionRequest) error {
	if request.SchemaVersion != SchemaVersion || !accountIDPattern.MatchString(request.AccountID) || request.ExpectedLifecycleVersion == 0 ||
		request.RecoveryDigest.Purpose != webaccess.PurposeLocalRecovery || webaccess.ValidateCorrelationDigest(request.RecoveryDigest) != nil ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC || request.RecoveryExpiresAt.IsZero() ||
		request.RecoveryExpiresAt.Location() != time.UTC || !request.RecoveryExpiresAt.After(request.RequestedAt) ||
		request.RecoveryExpiresAt.Sub(request.RequestedAt) > ActivationTTL || webaccess.ValidateOrganizationID(request.OrganizationID) != nil {
		return webaccess.ErrInvalidContract
	}
	return nil
}

type RecoveryRequest struct {
	SchemaVersion  string
	OrganizationID string
	Username       string
	Recovery       webaccess.OpaqueValue
	NewPassword    *Password
	RequestedAt    time.Time
}

type PasswordChangeRequest struct {
	SchemaVersion             string
	OrganizationID            string
	AccountID                 string
	Username                  string
	ApplicationSubject        string
	CurrentPassword           *Password
	NewPassword               *Password
	SourceDigest              string
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	RequestedAt               time.Time
}

type LifecycleAction string

const (
	LifecycleDisable LifecycleAction = "DISABLE"
	LifecycleRemove  LifecycleAction = "REMOVE"
)

type LifecycleRequest struct {
	SchemaVersion            string
	OrganizationID           string
	AccountID                string
	ExpectedLifecycleVersion uint64
	Action                   LifecycleAction
	ActorID                  string
	RequestedAt              time.Time
}

func ValidateLifecycleRequest(request LifecycleRequest) error {
	if request.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		!accountIDPattern.MatchString(request.AccountID) || request.ExpectedLifecycleVersion == 0 ||
		(request.Action != LifecycleDisable && request.Action != LifecycleRemove) || !accountIDPattern.MatchString(request.ActorID) ||
		request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return webaccess.ErrInvalidContract
	}
	return nil
}

type AccountStatus struct {
	OrganizationID     string       `json:"organization_id"`
	AccountID          string       `json:"account_id"`
	Username           string       `json:"username"`
	ApplicationSubject string       `json:"application_subject"`
	State              AccountState `json:"state"`
	CredentialVersion  uint64       `json:"credential_version"`
	LifecycleVersion   uint64       `json:"lifecycle_version"`
	RevocationVersion  uint64       `json:"revocation_version"`
}

func ValidateAccountStatus(status AccountStatus) error {
	principal := Principal{OrganizationID: status.OrganizationID, AccountID: status.AccountID, Username: status.Username,
		ApplicationSubject: status.ApplicationSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
		RevocationVersion: status.RevocationVersion, CredentialVersion: status.CredentialVersion,
		LifecycleVersion: status.LifecycleVersion, State: status.State}
	return ValidatePrincipal(principal)
}

func ValidateAuthenticationResult(result AuthenticationResult) error {
	if webaccess.ValidateGovernedPrincipal(result.Principal) != nil || result.ProviderID != AdapterName ||
		webaccess.ValidateCustodyReference(result.CustodyReference) != nil || result.AuthenticatedAt.IsZero() ||
		result.AuthenticatedAt.Location() != time.UTC || result.Strength != webaccess.StrengthAAL1 {
		return webaccess.ErrInvalidContract
	}
	return nil
}

type Store interface {
	Provision(context.Context, ProvisionRequest) (Principal, error)
	Activate(context.Context, ActivationRequest, VerifierRecord) (Principal, error)
	Authenticate(context.Context, AuthenticationRequest, VerifierRecord, func(VerifierRecord) bool) (Principal, error)
	ResolveSession(context.Context, string, string) (webaccess.GovernedPrincipal, error)
	ValidateSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error
	BeginRecovery(context.Context, RecoveryProvisionRequest) (Principal, error)
	CompleteRecovery(context.Context, RecoveryRequest, VerifierRecord) (Principal, error)
	ChangePassword(context.Context, PasswordChangeRequest, VerifierRecord, VerifierRecord, func(VerifierRecord) bool, func(VerifierRecord) bool) (Principal, error)
	ApplyLifecycle(context.Context, LifecycleRequest) (Principal, error)
	AccountStatus(context.Context, string, string) (AccountStatus, error)
	ListAdministrators(context.Context, string, int) ([]AccountStatus, error)
	ApplyAdministratorMutation(context.Context, AdministratorMutationRequest) (AdministratorMutationResult, error)
}

func NormalizeUsername(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if !usernamePattern.MatchString(value) {
		return "", webaccess.ErrInvalidContract
	}
	return value, nil
}

func DigestLoginSource(address netip.Addr) (string, error) {
	if !address.IsValid() {
		return "", webaccess.ErrInvalidContract
	}
	hash := sha3.New384()
	_, _ = hash.Write([]byte("pqcscan:local-password:login-source:v1\x00"))
	_, _ = hash.Write([]byte(address.Unmap().String()))
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func ValidateSourceDigest(value string) error {
	if !sourceDigestPattern.MatchString(value) {
		return webaccess.ErrInvalidContract
	}
	return nil
}
