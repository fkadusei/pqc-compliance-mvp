package localpassword

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

type AdministratorAction string

const (
	AdministratorAdd     AdministratorAction = "ADD"
	AdministratorDisable AdministratorAction = "DISABLE"
	AdministratorRemove  AdministratorAction = "REMOVE"
)

type AdministratorMutationRequest struct {
	SchemaVersion                  string
	OrganizationID                 string
	RequestID                      string
	Action                         AdministratorAction
	ActorAccountID                 string
	ActorSubject                   string
	ExpectedActorCredentialVersion uint64
	ExpectedActorLifecycleVersion  uint64
	ExpectedActorRevocationVersion uint64
	TargetAccountID                string
	ExpectedTargetLifecycleVersion uint64
	TargetUsername                 string
	TargetSubject                  string
	ActivationDigest               webaccess.CorrelationDigest
	ActivationExpiresAt            time.Time
	RequestedAt                    time.Time
}

type AdministratorMutationResult struct {
	Status   AccountStatus
	Replayed bool
}

func ValidateAdministratorMutationRequest(request AdministratorMutationRequest) error {
	if request.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		!accountIDPattern.MatchString(request.RequestID) || !accountIDPattern.MatchString(request.ActorAccountID) ||
		!accountIDPattern.MatchString(request.TargetAccountID) || request.ActorAccountID == request.TargetAccountID ||
		strings.TrimSpace(request.ActorSubject) != request.ActorSubject || request.ActorSubject == "" ||
		request.ExpectedActorCredentialVersion == 0 || request.ExpectedActorLifecycleVersion == 0 ||
		request.ExpectedActorRevocationVersion == 0 || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return webaccess.ErrInvalidContract
	}
	if webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID,
		Subject: request.ActorSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator},
		RevocationVersion: request.ExpectedActorRevocationVersion}) != nil {
		return webaccess.ErrInvalidContract
	}
	switch request.Action {
	case AdministratorAdd:
		if request.ExpectedTargetLifecycleVersion != 0 || !usernamePattern.MatchString(request.TargetUsername) ||
			strings.ToLower(request.TargetUsername) != request.TargetUsername || strings.TrimSpace(request.TargetSubject) != request.TargetSubject ||
			request.TargetSubject == "" || request.ActivationDigest.Purpose != webaccess.PurposeLocalActivation ||
			webaccess.ValidateCorrelationDigest(request.ActivationDigest) != nil || request.ActivationExpiresAt.IsZero() ||
			request.ActivationExpiresAt.Location() != time.UTC || !request.ActivationExpiresAt.After(request.RequestedAt) ||
			request.ActivationExpiresAt.Sub(request.RequestedAt) > ActivationTTL {
			return webaccess.ErrInvalidContract
		}
		if webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: request.OrganizationID,
			Subject: request.TargetSubject, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}) != nil {
			return webaccess.ErrInvalidContract
		}
	case AdministratorDisable, AdministratorRemove:
		if request.ExpectedTargetLifecycleVersion == 0 || request.TargetUsername != "" || request.TargetSubject != "" ||
			request.ActivationDigest != (webaccess.CorrelationDigest{}) || !request.ActivationExpiresAt.IsZero() {
			return webaccess.ErrInvalidContract
		}
	default:
		return webaccess.ErrInvalidContract
	}
	return nil
}

func ValidateAdministratorMutationResult(result AdministratorMutationResult) error {
	return ValidateAccountStatus(result.Status)
}

func (provider *Provider) ListAdministrators(ctx context.Context, organizationID string, limit int) ([]AccountStatus, error) {
	if provider == nil || provider.store == nil || webaccess.ValidateOrganizationID(organizationID) != nil || limit < 1 || limit > 100 {
		return nil, webaccess.ErrInvalidContract
	}
	values, err := provider.store.ListAdministrators(ctx, organizationID, limit)
	if err != nil {
		return nil, err
	}
	if len(values) > limit || !sort.SliceIsSorted(values, func(i, j int) bool { return values[i].AccountID < values[j].AccountID }) {
		return nil, webaccess.ErrInvalidContract
	}
	return append([]AccountStatus(nil), values...), nil
}

func (provider *Provider) ApplyAdministratorMutation(ctx context.Context, request AdministratorMutationRequest) (AdministratorMutationResult, error) {
	if provider == nil || provider.store == nil || ValidateAdministratorMutationRequest(request) != nil {
		return AdministratorMutationResult{}, webaccess.ErrInvalidContract
	}
	return provider.store.ApplyAdministratorMutation(ctx, request)
}
