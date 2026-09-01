// Package manageduser defines private-administrator provisioning and one-use
// activation for ordinary production-managed local users. It contains no HTTP
// route, email delivery, self-registration, or default credential.
package manageduser

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion        = "1.0.0"
	MaximumInvitationTTL = 24 * time.Hour
)

var (
	ErrInvalidContract = errors.New("managed user: invalid contract")
	ErrConflict        = errors.New("managed user: conflict")
	ErrUnavailable     = errors.New("managed user: unavailable")
)

type InvitationState string

const (
	InvitationActive   InvitationState = "ACTIVE"
	InvitationConsumed InvitationState = "CONSUMED"
	InvitationExpired  InvitationState = "EXPIRED"
	InvitationRevoked  InvitationState = "REVOKED"
)

type Invitation struct {
	SchemaVersion                  string
	OrganizationID                 string
	InvitationID                   string
	ProvisionRequestID             string
	ActorAccountID                 string
	ActorSubject                   string
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	AccountID                      string
	Username                       string
	ApplicationSubject             string
	Roles                          []webaccess.Role
	State                          InvitationState
	Version                        uint64
	ExpiresAt                      time.Time
	ClosedAt                       *time.Time
	CreatedAt                      time.Time
}

func ValidateInvitation(invitation Invitation) error {
	if invitation.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(invitation.OrganizationID) != nil ||
		localmanaged.ValidateAccountID(invitation.InvitationID) != nil || localmanaged.ValidateAccountID(invitation.ProvisionRequestID) != nil ||
		localmanaged.ValidateAccountID(invitation.ActorAccountID) != nil || localmanaged.ValidateAccountID(invitation.AccountID) != nil ||
		invitation.ActorAccountID == invitation.AccountID || invitation.Version == 0 ||
		invitation.ExpectedActorCredentialVersion == 0 || invitation.ExpectedActorLifecycleVersion == 0 ||
		invitation.ExpectedActorRevocationVersion == 0 ||
		ValidateOrdinaryRoles(invitation.Roles) != nil || !canonicalTime(invitation.ExpiresAt) || !canonicalTime(invitation.CreatedAt) ||
		!invitation.ExpiresAt.After(invitation.CreatedAt) || invitation.ExpiresAt.Sub(invitation.CreatedAt) > MaximumInvitationTTL {
		return ErrInvalidContract
	}
	username, usernameErr := localmanaged.NormalizeUsername(invitation.Username)
	if usernameErr != nil || username != invitation.Username || validateSubject(invitation.OrganizationID, invitation.ActorSubject,
		[]webaccess.Role{webaccess.RoleOrganizationAdministrator}) != nil ||
		validateSubject(invitation.OrganizationID, invitation.ApplicationSubject, invitation.Roles) != nil {
		return ErrInvalidContract
	}
	switch invitation.State {
	case InvitationActive:
		if invitation.ClosedAt != nil || invitation.Version != 1 {
			return ErrInvalidContract
		}
	case InvitationConsumed:
		if invitation.ClosedAt == nil || !canonicalTime(*invitation.ClosedAt) || invitation.ClosedAt.Before(invitation.CreatedAt) ||
			invitation.ClosedAt.After(invitation.ExpiresAt) || invitation.Version != 2 {
			return ErrInvalidContract
		}
	case InvitationExpired:
		if invitation.ClosedAt == nil || !canonicalTime(*invitation.ClosedAt) || invitation.ClosedAt.Before(invitation.ExpiresAt) ||
			invitation.Version != 2 {
			return ErrInvalidContract
		}
	case InvitationRevoked:
		if invitation.ClosedAt == nil || !canonicalTime(*invitation.ClosedAt) || invitation.ClosedAt.Before(invitation.CreatedAt) ||
			!invitation.ClosedAt.Before(invitation.ExpiresAt) || invitation.Version != 2 {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

func (invitation Invitation) DefensiveCopy() Invitation {
	invitation.Roles = append([]webaccess.Role(nil), invitation.Roles...)
	if invitation.ClosedAt != nil {
		value := *invitation.ClosedAt
		invitation.ClosedAt = &value
	}
	return invitation
}

type ProvisionRequest struct {
	SchemaVersion                  string
	RequestID                      string
	InvitationID                   string
	OrganizationID                 string
	ActorAccountID                 string
	ActorSubject                   string
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	AccountID                      string
	Username                       string
	ApplicationSubject             string
	Roles                          []webaccess.Role
	RequestedAt                    time.Time
	ExpiresAt                      time.Time
}

func ValidateProvisionRequest(request ProvisionRequest) error {
	invitation := Invitation{SchemaVersion: request.SchemaVersion, OrganizationID: request.OrganizationID,
		InvitationID: request.InvitationID, ProvisionRequestID: request.RequestID, ActorAccountID: request.ActorAccountID,
		ActorSubject: request.ActorSubject, ExpectedActorCredentialVersion: request.ExpectedActorCredentialVersion,
		ExpectedActorLifecycleVersion:  request.ExpectedActorLifecycleVersion,
		ExpectedActorRevocationVersion: request.ExpectedActorRevocationVersion, AccountID: request.AccountID, Username: request.Username,
		ApplicationSubject: request.ApplicationSubject, Roles: request.Roles, State: InvitationActive, Version: 1,
		ExpiresAt: request.ExpiresAt, CreatedAt: request.RequestedAt}
	if request.ExpectedActorCredentialVersion == 0 || request.ExpectedActorLifecycleVersion == 0 ||
		request.ExpectedActorRevocationVersion == 0 || ValidateInvitation(invitation) != nil {
		return ErrInvalidContract
	}
	return nil
}

type ProvisionCommand struct {
	Request    ProvisionRequest
	Capability webaccess.CorrelationDigest
}

func ValidateProvisionCommand(command ProvisionCommand) error {
	if ValidateProvisionRequest(command.Request) != nil || command.Capability.Purpose != webaccess.PurposeLocalUserActivation ||
		webaccess.ValidateCorrelationDigest(command.Capability) != nil {
		return ErrInvalidContract
	}
	return nil
}

type ProvisionResult struct {
	Invitation Invitation
	Capability webaccess.OpaqueValue `json:"-"`
	Replayed   bool
}

type ActivationRequest struct {
	SchemaVersion  string
	RequestID      string
	OrganizationID string
	InvitationID   string
	Capability     webaccess.OpaqueValue  `json:"-"`
	NewPassword    *localmanaged.Password `json:"-"`
	RequestedAt    time.Time
}

func ValidateActivationRequest(request ActivationRequest) error {
	if request.SchemaVersion != SchemaVersion || localmanaged.ValidateAccountID(request.RequestID) != nil ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || localmanaged.ValidateAccountID(request.InvitationID) != nil ||
		request.Capability.Reveal() == "" || request.NewPassword == nil || !canonicalTime(request.RequestedAt) {
		return ErrInvalidContract
	}
	return nil
}

type ActivationResult struct {
	Principal localmanaged.Principal
	Replayed  bool
}

type RevokeRequest struct {
	SchemaVersion                  string
	RequestID                      string
	OrganizationID                 string
	InvitationID                   string
	ExpectedInvitationVersion      uint64
	ActorAccountID                 string
	ActorSubject                   string
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	RequestedAt                    time.Time
}

func ValidateRevokeRequest(request RevokeRequest) error {
	if request.SchemaVersion != SchemaVersion || localmanaged.ValidateAccountID(request.RequestID) != nil ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || localmanaged.ValidateAccountID(request.InvitationID) != nil ||
		request.ExpectedInvitationVersion != 1 || localmanaged.ValidateAccountID(request.ActorAccountID) != nil ||
		request.ExpectedActorCredentialVersion == 0 || request.ExpectedActorLifecycleVersion == 0 ||
		request.ExpectedActorRevocationVersion == 0 || !canonicalTime(request.RequestedAt) ||
		validateSubject(request.OrganizationID, request.ActorSubject,
			[]webaccess.Role{webaccess.RoleOrganizationAdministrator}) != nil {
		return ErrInvalidContract
	}
	return nil
}

type RevokeResult struct {
	Invitation Invitation
	Replayed   bool
}

func ValidateOrdinaryRoles(roles []webaccess.Role) error {
	if webaccess.ValidateRoles(roles) != nil || !sort.SliceIsSorted(roles, func(i, j int) bool { return roles[i] < roles[j] }) {
		return ErrInvalidContract
	}
	for _, role := range roles {
		if role == webaccess.RoleOrganizationAdministrator || role == webaccess.RolePlatformOperator {
			return ErrInvalidContract
		}
	}
	return nil
}

type Store interface {
	LookupManagedUserProvision(context.Context, ProvisionRequest) (Invitation, bool, error)
	ProvisionManagedUser(context.Context, ProvisionCommand) (Invitation, bool, error)
	ResolveManagedUserInvitation(context.Context, string, string) (Invitation, error)
	LookupManagedUserActivation(context.Context, ActivationRequest) (ActivationResult, bool, error)
	ActivateManagedUser(context.Context, ActivationRequest, localmanaged.VerifierRecord) (ActivationResult, error)
	RevokeManagedUserInvitation(context.Context, RevokeRequest) (RevokeResult, error)
}

type PasswordService interface {
	Create(context.Context, *localmanaged.Password, string) (localmanaged.VerifierRecord, error)
}

type Service struct {
	store     Store
	passwords PasswordService
}

func NewService(store Store, passwords PasswordService) (*Service, error) {
	if store == nil || passwords == nil {
		return nil, ErrInvalidContract
	}
	return &Service{store: store, passwords: passwords}, nil
}

func (*Service) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localmanaged.AdapterName, Class: webaccess.ClassProduction}
}

func (service *Service) Provision(ctx context.Context, request ProvisionRequest) (ProvisionResult, error) {
	if service == nil || ValidateProvisionRequest(request) != nil {
		return ProvisionResult{}, ErrInvalidContract
	}
	if invitation, found, err := service.store.LookupManagedUserProvision(ctx, request); err != nil {
		return ProvisionResult{}, err
	} else if found {
		return ProvisionResult{Invitation: invitation.DefensiveCopy(), Replayed: true}, nil
	}
	capability, digest, err := webaccess.IssueCorrelation(webaccess.PurposeLocalUserActivation)
	if err != nil {
		return ProvisionResult{}, ErrUnavailable
	}
	invitation, replayed, err := service.store.ProvisionManagedUser(ctx, ProvisionCommand{Request: request, Capability: digest})
	if err != nil {
		return ProvisionResult{}, err
	}
	result := ProvisionResult{Invitation: invitation.DefensiveCopy(), Replayed: replayed}
	if !replayed {
		result.Capability = capability
	}
	return result, nil
}

func (service *Service) Activate(ctx context.Context, request ActivationRequest) (ActivationResult, error) {
	if service == nil || ValidateActivationRequest(request) != nil {
		return ActivationResult{}, ErrInvalidContract
	}
	if replay, found, err := service.store.LookupManagedUserActivation(ctx, request); err != nil {
		return ActivationResult{}, err
	} else if found {
		return replay, nil
	}
	invitation, err := service.store.ResolveManagedUserInvitation(ctx, request.OrganizationID, request.InvitationID)
	if err != nil || invitation.State != InvitationActive || request.RequestedAt.Before(invitation.CreatedAt) ||
		!request.RequestedAt.Before(invitation.ExpiresAt) {
		return ActivationResult{}, ErrConflict
	}
	record, err := service.passwords.Create(ctx, request.NewPassword, invitation.Username)
	if err != nil {
		return ActivationResult{}, err
	}
	defer clearVerifier(&record)
	return service.store.ActivateManagedUser(ctx, request, record)
}

func (service *Service) Revoke(ctx context.Context, request RevokeRequest) (RevokeResult, error) {
	if service == nil || ValidateRevokeRequest(request) != nil {
		return RevokeResult{}, ErrInvalidContract
	}
	return service.store.RevokeManagedUserInvitation(ctx, request)
}

func validateSubject(organizationID, subject string, roles []webaccess.Role) error {
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: organizationID, Subject: subject,
		Roles: append([]webaccess.Role(nil), roles...), RevocationVersion: 1})
}

func clearVerifier(record *localmanaged.VerifierRecord) {
	if record == nil {
		return
	}
	for index := range record.Salt {
		record.Salt[index] = 0
	}
	for index := range record.Digest {
		record.Digest[index] = 0
	}
}

func canonicalTime(value time.Time) bool { return !value.IsZero() && value.Location() == time.UTC }
