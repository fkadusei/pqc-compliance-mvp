package webaccess

import (
	"errors"
	"reflect"
	"sort"
	"testing"
)

func TestRoleMatrixIsClosedAndDeterministic(t *testing.T) {
	first, second := RoleMatrix(), RoleMatrix()
	if len(first) == 0 || !reflect.DeepEqual(first, second) {
		t.Fatal("role matrix is empty or nondeterministic")
	}
	seenRoles := map[Role]struct{}{}
	for _, permission := range first {
		seenRoles[permission.Role] = struct{}{}
		resolved, err := AuthorizeRole(permission.Role, permission.Capability)
		if err != nil || resolved != permission {
			t.Fatalf("matrix permission did not round trip: %+v error=%v", permission, err)
		}
	}
	if len(seenRoles) != 6 {
		t.Fatalf("role count=%d want=6", len(seenRoles))
	}
}

func TestRolesCannotCrossAuthorityBoundaries(t *testing.T) {
	denials := []struct {
		role       Role
		capability Capability
	}{
		{RoleSecurityAnalyst, CapabilityOrganizationGovern},
		{RoleAuditor, CapabilityScanOperate},
		{RoleAssetOwner, CapabilityPortfolioRead},
		{RolePlatformOperator, CapabilityPolicyGovern},
		{RolePlatformOperator, CapabilityTechnicalEvidenceRead},
		{RoleAuditor, CapabilityRelationshipRead},
		{RoleAssetOwner, CapabilityEvidenceHistoryRead},
		{RoleExecutiveViewer, CapabilityAssetRead},
		{"superuser", CapabilityOrganizationGovern},
	}
	for _, denial := range denials {
		if _, err := AuthorizeRole(denial.role, denial.capability); !errors.Is(err, ErrForbidden) {
			t.Fatalf("role=%s capability=%s error=%v", denial.role, denial.capability, err)
		}
	}
	permission, err := AuthorizeRole(RoleAssetOwner, CapabilityAssignedAssetRead)
	if err != nil || permission.Scope != ScopeAssigned {
		t.Fatalf("asset owner permission=%+v error=%v", permission, err)
	}
	permission, err = AuthorizeRole(RoleExecutiveViewer, CapabilityExecutiveSummaryRead)
	if err != nil || permission.Scope != ScopeMinimized {
		t.Fatalf("executive permission=%+v error=%v", permission, err)
	}
	permission, err = AuthorizeRole(RoleAuditor, CapabilityEvidenceHistoryRead)
	if err != nil || permission.Scope != ScopeMinimized {
		t.Fatalf("auditor history permission=%+v error=%v", permission, err)
	}
	permission, err = AuthorizeRole(RoleSecurityAnalyst, CapabilityRelationshipRead)
	if err != nil || permission.Scope != ScopeOrganization {
		t.Fatalf("analyst relationship permission=%+v error=%v", permission, err)
	}
	permission, err = AuthorizeRole(RolePlatformOperator, CapabilityScanOperate)
	if err != nil || permission.Scope != ScopeDeployment {
		t.Fatalf("platform permission=%+v error=%v", permission, err)
	}
}

func TestPlatformOperatorCannotBeCombinedWithCustomerRoles(t *testing.T) {
	for _, roles := range [][]Role{
		{RoleOrganizationAdministrator, RolePlatformOperator},
		{RolePlatformOperator, RoleSecurityAnalyst},
		{RoleAssetOwner, RolePlatformOperator},
	} {
		sort.Slice(roles, func(i, j int) bool { return roles[i] < roles[j] })
		if ValidateRoles(roles) == nil {
			t.Fatalf("mixed platform/customer roles accepted: %v", roles)
		}
	}
	if ValidateRoles([]Role{RolePlatformOperator}) != nil {
		t.Fatal("exact platform-operator role rejected")
	}
}

func TestGovernedPrincipalUsesStrongestAuthorizedScope(t *testing.T) {
	principal := GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001",
		Roles: []Role{RoleAssetOwner, RoleSecurityAnalyst}, RevocationVersion: 1}
	permission, err := AuthorizePrincipal(principal, CapabilityAssignedAssetRead)
	if err != nil || permission.Scope != ScopeAssigned {
		t.Fatalf("assigned permission=%+v error=%v", permission, err)
	}
	permission, err = AuthorizePrincipal(principal, CapabilityPortfolioRead)
	if err != nil || permission.Role != RoleSecurityAnalyst || permission.Scope != ScopeOrganization {
		t.Fatalf("portfolio permission=%+v error=%v", permission, err)
	}
	principal.Roles = []Role{RoleSecurityAnalyst, RoleAssetOwner}
	if _, err := AuthorizePrincipal(principal, CapabilityPortfolioRead); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("noncanonical role set error=%v", err)
	}
}
