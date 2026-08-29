package postgres

import (
	"context"
	"database/sql"
	"errors"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

const LocalIdentityStatusSchemaVersion = "1.0.0"

// LocalIdentityStatus is a secret-free installer projection for any exact
// evaluation identity role. It does not grant browser or tenant authority.
type LocalIdentityStatus struct {
	SchemaVersion      string                     `json:"schema_version"`
	OrganizationID     string                     `json:"organization_id"`
	AccountID          string                     `json:"account_id"`
	Username           string                     `json:"username"`
	ApplicationSubject string                     `json:"application_subject"`
	Roles              []webaccess.Role           `json:"roles"`
	State              localpassword.AccountState `json:"state"`
	CredentialVersion  uint64                     `json:"credential_version"`
	LifecycleVersion   uint64                     `json:"lifecycle_version"`
	RevocationVersion  uint64                     `json:"revocation_version"`
}

func ValidateLocalIdentityStatus(status LocalIdentityStatus) error {
	principal := localpassword.Principal{OrganizationID: status.OrganizationID, AccountID: status.AccountID, Username: status.Username,
		ApplicationSubject: status.ApplicationSubject, Roles: append([]webaccess.Role(nil), status.Roles...),
		State: status.State, CredentialVersion: status.CredentialVersion, LifecycleVersion: status.LifecycleVersion,
		RevocationVersion: status.RevocationVersion}
	if status.SchemaVersion != LocalIdentityStatusSchemaVersion || localpassword.ValidatePrincipal(principal) != nil {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func (status LocalIdentityStatus) DefensiveCopy() LocalIdentityStatus {
	status.Roles = append([]webaccess.Role(nil), status.Roles...)
	return status
}

func (s *Store) GetLocalIdentityStatus(ctx context.Context, organizationID, accountID string) (LocalIdentityStatus, error) {
	if webaccess.ValidateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(accountID) {
		return LocalIdentityStatus{}, webaccess.ErrInvalidContract
	}
	var principal localpassword.Principal
	err := s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var err error
		principal, err = loadLocalPrincipalByAccount(ctx, tx, organizationID, accountID, false)
		return err
	})
	if errors.Is(err, ErrNotFound) {
		return LocalIdentityStatus{}, webaccess.ErrNotFound
	}
	if err != nil {
		return LocalIdentityStatus{}, err
	}
	status := LocalIdentityStatus{SchemaVersion: LocalIdentityStatusSchemaVersion, OrganizationID: principal.OrganizationID,
		AccountID: principal.AccountID, Username: principal.Username, ApplicationSubject: principal.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), principal.Roles...), State: principal.State, CredentialVersion: principal.CredentialVersion,
		LifecycleVersion: principal.LifecycleVersion, RevocationVersion: principal.RevocationVersion}
	if ValidateLocalIdentityStatus(status) != nil {
		return LocalIdentityStatus{}, webaccess.ErrInvalidContract
	}
	return status.DefensiveCopy(), nil
}
