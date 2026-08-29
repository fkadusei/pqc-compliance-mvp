package webaccess

import "sort"

type Role string

const (
	RoleOrganizationAdministrator Role = "organization-admin"
	RoleSecurityAnalyst           Role = "security-analyst"
	RoleAuditor                   Role = "auditor"
	RoleAssetOwner                Role = "asset-owner"
	RolePlatformOperator          Role = "platform-operator"
	RoleExecutiveViewer           Role = "executive-viewer"
)

type Capability string

const (
	CapabilityPortfolioRead         Capability = "portfolio-read"
	CapabilityAssetRead             Capability = "asset-read"
	CapabilityTechnicalEvidenceRead Capability = "technical-evidence-read"
	CapabilityEvidenceHistoryRead   Capability = "evidence-history-read"
	CapabilityRelationshipRead      Capability = "relationship-read"
	CapabilityAuditRead             Capability = "audit-read"
	CapabilityOrganizationGovern    Capability = "organization-govern"
	CapabilityPolicyGovern          Capability = "policy-govern"
	CapabilityScanOperate           Capability = "scan-operate"
	CapabilityAssignedAssetRead     Capability = "assigned-asset-read"
	CapabilityExecutiveSummaryRead  Capability = "executive-summary-read"
)

type ResourceScope string

const (
	ScopeOrganization ResourceScope = "ORGANIZATION"
	ScopeDeployment   ResourceScope = "DEPLOYMENT"
	ScopeAssigned     ResourceScope = "ASSIGNED_ASSET"
	ScopeMinimized    ResourceScope = "MINIMIZED"
)

type Permission struct {
	Role       Role
	Capability Capability
	Scope      ResourceScope
}

var rolePermissions = map[Role]map[Capability]ResourceScope{
	RoleOrganizationAdministrator: {
		CapabilityPortfolioRead: ScopeOrganization, CapabilityAssetRead: ScopeOrganization,
		CapabilityTechnicalEvidenceRead: ScopeOrganization, CapabilityEvidenceHistoryRead: ScopeOrganization,
		CapabilityRelationshipRead: ScopeOrganization, CapabilityAuditRead: ScopeOrganization,
		CapabilityOrganizationGovern: ScopeOrganization, CapabilityPolicyGovern: ScopeOrganization,
		CapabilityScanOperate: ScopeOrganization, CapabilityAssignedAssetRead: ScopeOrganization,
		CapabilityExecutiveSummaryRead: ScopeOrganization,
	},
	RoleSecurityAnalyst: {
		CapabilityPortfolioRead: ScopeOrganization, CapabilityAssetRead: ScopeOrganization,
		CapabilityTechnicalEvidenceRead: ScopeOrganization, CapabilityEvidenceHistoryRead: ScopeOrganization,
		CapabilityRelationshipRead: ScopeOrganization, CapabilityAuditRead: ScopeMinimized,
		CapabilityExecutiveSummaryRead: ScopeOrganization,
	},
	RoleAuditor: {
		CapabilityPortfolioRead: ScopeOrganization, CapabilityAssetRead: ScopeOrganization,
		CapabilityTechnicalEvidenceRead: ScopeMinimized, CapabilityEvidenceHistoryRead: ScopeMinimized,
		CapabilityAuditRead:            ScopeOrganization,
		CapabilityExecutiveSummaryRead: ScopeOrganization,
	},
	RoleAssetOwner: {
		CapabilityAssignedAssetRead: ScopeAssigned,
	},
	RolePlatformOperator: {
		CapabilityScanOperate: ScopeDeployment,
	},
	RoleExecutiveViewer: {
		CapabilityExecutiveSummaryRead: ScopeMinimized,
	},
}

func ValidateRoles(roles []Role) error {
	if len(roles) < 1 || len(roles) > len(rolePermissions) || !sort.SliceIsSorted(roles, func(i, j int) bool { return roles[i] < roles[j] }) {
		return ErrInvalidContract
	}
	seen := map[Role]struct{}{}
	for _, role := range roles {
		if _, exists := rolePermissions[role]; !exists {
			return ErrInvalidContract
		}
		if _, exists := seen[role]; exists {
			return ErrInvalidContract
		}
		seen[role] = struct{}{}
	}
	if _, platform := seen[RolePlatformOperator]; platform && len(roles) != 1 {
		return ErrInvalidContract
	}
	return nil
}

func AuthorizeRole(role Role, capability Capability) (Permission, error) {
	scope, allowed := rolePermissions[role][capability]
	if !allowed {
		return Permission{}, ErrForbidden
	}
	return Permission{Role: role, Capability: capability, Scope: scope}, nil
}

func AuthorizePrincipal(principal GovernedPrincipal, capability Capability) (Permission, error) {
	if ValidateGovernedPrincipal(principal) != nil {
		return Permission{}, ErrUnauthenticated
	}
	best := Permission{}
	for _, role := range principal.Roles {
		permission, err := AuthorizeRole(role, capability)
		if err != nil {
			continue
		}
		if best.Role == "" || scopeRank(permission.Scope) > scopeRank(best.Scope) {
			best = permission
		}
	}
	if best.Role == "" {
		return Permission{}, ErrForbidden
	}
	return best, nil
}

func RoleMatrix() []Permission {
	roles := make([]Role, 0, len(rolePermissions))
	for role := range rolePermissions {
		roles = append(roles, role)
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i] < roles[j] })
	var matrix []Permission
	for _, role := range roles {
		capabilities := make([]Capability, 0, len(rolePermissions[role]))
		for capability := range rolePermissions[role] {
			capabilities = append(capabilities, capability)
		}
		sort.Slice(capabilities, func(i, j int) bool { return capabilities[i] < capabilities[j] })
		for _, capability := range capabilities {
			matrix = append(matrix, Permission{Role: role, Capability: capability, Scope: rolePermissions[role][capability]})
		}
	}
	return matrix
}

func scopeRank(scope ResourceScope) int {
	switch scope {
	case ScopeDeployment:
		return 4
	case ScopeOrganization:
		return 3
	case ScopeAssigned:
		return 2
	case ScopeMinimized:
		return 1
	default:
		return 0
	}
}
