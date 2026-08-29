package postgres

import (
	"testing"

	"github.com/example/pqcscan/internal/identityprovider/localpassword"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestLocalIdentityStatusSupportsExactSeparatedRoles(t *testing.T) {
	status := LocalIdentityStatus{SchemaVersion: LocalIdentityStatusSchemaVersion, OrganizationID: "org-001",
		AccountID: "platform-operator", Username: "platform.operator", ApplicationSubject: "platform-operator",
		Roles: []webaccess.Role{webaccess.RolePlatformOperator}, State: localpassword.AccountActive,
		CredentialVersion: 1, LifecycleVersion: 2, RevocationVersion: 1}
	if ValidateLocalIdentityStatus(status) != nil {
		t.Fatal("exact platform operator status rejected")
	}
	copy := status.DefensiveCopy()
	copy.Roles[0] = webaccess.RoleOrganizationAdministrator
	if status.Roles[0] != webaccess.RolePlatformOperator {
		t.Fatal("status retained caller-owned role slice")
	}
	status.Roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator, webaccess.RolePlatformOperator}
	if ValidateLocalIdentityStatus(status) == nil {
		t.Fatal("mixed platform/customer status accepted")
	}
}
